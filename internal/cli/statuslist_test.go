package cli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The machine policy's require_revocations.max_age applies to the status
// list a tag points at: a list signed longer ago than that, a list that is
// missing and a list that is too short all refuse.
func TestFreshStatusFollowsMaxAge(t *testing.T) {
	pub, priv, err := tag.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	kid := tag.Fingerprint(pub)
	const uri = "urn:agent-tag:status-list:test"
	now := time.Now()
	list, err := statuslist.NewList(1, 64)
	if err != nil {
		t.Fatal(err)
	}
	trust := tag.TrustSet{}
	if err := trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	signedAt := func(at time.Time) statuslist.Lists {
		token, err := tag.SignStatusList(priv, uri, list, at, time.Hour, 1)
		if err != nil {
			t.Fatal(err)
		}
		l, err := tag.ParseStatusList(token, trust)
		if err != nil {
			t.Fatal(err)
		}
		return statuslist.Lists{l}
	}
	v := func(lists statuslist.Lists) *verifier {
		return &verifier{status: lists, policy: &policy.Policy{Dir: "/etc/agent-tag"}, regs: &registry.Set{}}
	}
	ref := statuslist.Ref{Idx: 5, URI: uri}
	maxAge := time.Hour

	if err := v(signedAt(now.Add(-10*time.Minute))).freshStatus(kid, ref, now, maxAge); err != nil {
		t.Errorf("a list signed 10 minutes ago under max_age 1h: %v", err)
	}
	err = v(signedAt(now.Add(-2*time.Hour))).freshStatus(kid, ref, now, maxAge)
	if !errors.Is(err, ErrRevocationsRequired) || !strings.Contains(err.Error(), "more than 1h0m0s ago") {
		t.Errorf("a list signed 2 hours ago under max_age 1h: %v", err)
	}
	err = v(nil).freshStatus(kid, ref, now, maxAge)
	if !errors.Is(err, ErrRevocationsRequired) || !strings.Contains(err.Error(), "no status list") {
		t.Errorf("no list at all: %v", err)
	}
	err = v(signedAt(now)).freshStatus(kid, statuslist.Ref{Idx: 5, URI: "urn:other"}, now, maxAge)
	if !errors.Is(err, ErrRevocationsRequired) {
		t.Errorf("a tag that points at another list: %v", err)
	}
	err = v(signedAt(now)).freshStatus(kid, statuslist.Ref{Idx: 64, URI: uri}, now, maxAge)
	if !errors.Is(err, tag.ErrStatusBad) {
		t.Errorf("an index past the end of the list: %v", err)
	}
}

// A list only counts for the key that signed it.
func TestStatusListBelongsToItsKey(t *testing.T) {
	pub, priv, _ := tag.GenerateKey()
	other, _, _ := tag.GenerateKey()
	list, _ := statuslist.NewList(1, 64)
	if err := list.Set(5, statuslist.Invalid); err != nil {
		t.Fatal(err)
	}
	token, err := tag.SignStatusList(priv, "urn:x:y", list, time.Now(), 0, 1)
	if err != nil {
		t.Fatal(err)
	}
	l, err := tag.ParseStatusList(token, tag.TrustSet{tag.KeyID(pub): pub})
	if err != nil {
		t.Fatal(err)
	}
	lists := statuslist.Lists{l}
	if r, _ := lists.Lookup(tag.Fingerprint(pub), statuslist.Ref{Idx: 5, URI: "urn:x:y"}, time.Now()); !r.Found || r.Value != statuslist.Invalid {
		t.Errorf("the owner's own tag: %+v", r)
	}
	if r, _ := lists.Lookup(tag.Fingerprint(other), statuslist.Ref{Idx: 5, URI: "urn:x:y"}, time.Now()); r.Found {
		t.Errorf("another key's tag read the list: %+v", r)
	}
	if _, err := tag.ParseStatusList(token, tag.TrustSet{tag.KeyID(other): other}); !tag.IsUntrusted(err) {
		t.Errorf("a list of an untrusted key must say so: %v", err)
	}
}
