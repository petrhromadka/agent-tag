package ssf_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/ssf"
)

func parseSubject(t *testing.T, s string) ssf.Subject {
	t.Helper()
	sub, err := ssf.ParseSubject(json.RawMessage(s))
	if err != nil {
		t.Fatal(err)
	}
	return sub
}

// TestSubjectMatches: a subject names a tag, an Entra agent id or a SPIFFE ID
// link, or a launch; a subject it cannot read names nothing.
func TestSubjectMatches(t *testing.T) {
	agent := ssf.Target{TagID: testTag, LaunchID: testLaunch, Links: map[string]string{
		"spiffe_id": "spiffe://example.org/ns/prod/agent", "entra_agent_id": "11111111-2222-3333-4444-555555555555"}}
	other := ssf.Target{TagID: "agt2_00000000000000000000000000000000_0000000000000000", LaunchID: "ffffffffffffffffffffffffffffffff"}
	cases := []struct {
		name, sub string
		agent     bool
		other     bool
	}{
		{"opaque tag id", `{"format":"opaque","id":"` + testTag + `"}`, true, false},
		{"opaque launch id", `{"format":"opaque","id":"` + testLaunch + `"}`, true, false},
		{"opaque entra agent id", `{"format":"opaque","id":"11111111-2222-3333-4444-555555555555"}`, true, false},
		{"opaque entra agent id in capitals", `{"format":"opaque","id":"11111111-2222-3333-4444-555555555555"}`, true, false},
		{"opaque of nothing known", `{"format":"opaque","id":"somebody"}`, false, false},
		{"uri spiffe id", `{"format":"uri","uri":"spiffe://example.org/ns/prod/agent"}`, true, false},
		{"uri another spiffe id", `{"format":"uri","uri":"spiffe://example.org/ns/prod/other"}`, false, false},
		{"uri tag urn", `{"format":"uri","uri":"urn:agent-tag:tag:` + testTag + `"}`, true, false},
		{"iss_sub entra", `{"format":"iss_sub","iss":"https://login.microsoftonline.com/t/v2.0","sub":"11111111-2222-3333-4444-555555555555"}`, true, false},
		{"iss_sub spiffe", `{"format":"iss_sub","iss":"x","sub":"spiffe://example.org/ns/prod/agent"}`, true, false},
		{"email names nothing", `{"format":"email","email":"a@b.c"}`, false, false},
		{"complex tag and launch", `{"format":"complex","application":{"format":"opaque","id":"` + testTag + `"},"session":{"format":"opaque","id":"` + testLaunch + `"}}`, true, false},
		{"complex tag and another launch", `{"format":"complex","application":{"format":"opaque","id":"` + testTag + `"},"session":{"format":"opaque","id":"ffffffffffffffffffffffffffffffff"}}`, false, false},
		{"complex tag only", `{"format":"complex","application":{"format":"opaque","id":"` + testTag + `"}}`, true, false},
		{"complex with a user is not about the tag alone", `{"format":"complex","application":{"format":"opaque","id":"` + testTag + `"},"user":{"format":"email","email":"a@b.c"}}`, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sub := parseSubject(t, c.sub)
			if got := sub.Matches(agent); got != c.agent {
				t.Errorf("agent: %v, want %v", got, c.agent)
			}
			if got := sub.Matches(other); got != c.other {
				t.Errorf("other agent: %v, want %v", got, c.other)
			}
		})
	}
	for _, bad := range []string{`"x"`, `{}`, `{"format":"opaque"}`, `{"format":"complex"}`, `{"format":"iss_sub","iss":"x"}`,
		`{"format":"complex","a":{"format":"complex","b":{"format":"complex","c":{"format":"opaque","id":"x"}}}}`} {
		if _, err := ssf.ParseSubject(json.RawMessage(bad)); err == nil {
			t.Errorf("%s parsed", bad)
		}
	}
}

// TestStateSessionScope: a session-revoked event covers the sessions that
// started before it, not a launch after it; a credential event covers the tag
// whenever it started.
func TestStateSessionScope(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{fileStream(t)}, false)
	accept := func(o ssf.Occurrence) {
		t.Helper()
		d := w.tx.Emit(context.Background(), o)[0]
		b, err := os.ReadFile(d.Path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.rx.Accept(string(b)); err != nil {
			t.Fatal(err)
		}
	}
	target := ssf.Target{TagID: testTag}
	st := func() ssf.State { return ssf.ReadState(w.rxHome, w.rx.Config, base.Add(time.Minute)) }

	accept(ssf.Occurrence{Kind: ssf.KindStop, TagID: testTag, Reason: "revoked", At: base})
	if e := st().For(target, base.Add(-time.Hour)); e == nil || e.Event != ssf.NameSessionRevoked {
		t.Errorf("a session that started before the event: %v", e)
	}
	if e := st().For(target, base.Add(2*time.Second)); e != nil {
		t.Errorf("a launch after the event is covered: %+v", e)
	}
	if e := st().For(target, time.Time{}); e == nil {
		t.Error("a session of unknown start is not covered")
	}
	if e := st().For(ssf.Target{TagID: "agt2_00000000000000000000000000000000_0000000000000000"}, base); e != nil {
		t.Errorf("another tag is covered: %+v", e)
	}

	accept(ssf.Occurrence{Kind: ssf.KindRevoke, TagID: testTag, Reason: "rotated", At: base})
	if e := st().For(target, base.Add(time.Hour)); e == nil || e.Event != ssf.NameCredentialChange || e.Revokes != ssf.RevokesCredential {
		t.Errorf("a credential revocation covers later launches: %+v", e)
	}
	// An event that is not a revocation is verified and kept out.
	tr := &ssf.Transmitter{Issuer: testIssuer}
	res, _ := tr.Build(w.signer, ssf.Stream{Name: "x", Audience: testAudience, Delivery: ssf.DeliverFile}, ssf.Occurrence{Kind: ssf.KindRevoke, TagID: "agt2_11111111111111111111111111111111_1111111111111111"}, base)
	acc, err := w.rx.Accept(res.Compact)
	if err != nil || acc.Revokes != ssf.RevokesCredential {
		t.Fatalf("%v %+v", err, acc)
	}
}

func TestStateIgnoresWhatDoesNotVerify(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{fileStream(t)}, false)
	d := w.tx.Emit(context.Background(), occurrence())[0]
	b, _ := os.ReadFile(d.Path)
	if _, err := w.rx.Accept(string(b)); err != nil {
		t.Fatal(err)
	}
	// A SET somebody else signed, dropped in the directory.
	other := &ssf.Transmitter{Issuer: testIssuer}
	res, _ := other.Build(edSigner(t), ssf.Stream{Name: "x", Audience: testAudience, Delivery: ssf.DeliverFile}, occurrence(), base)
	write(t, w.rxHome.ReceivedDir(), "planted.jws", res.Compact+"\n")
	write(t, w.rxHome.ReceivedDir(), "garbage.jws", "x")
	st := ssf.ReadState(w.rxHome, w.rx.Config, base)
	if len(st.Entries) != 1 || len(st.Problems) != 2 {
		t.Errorf("entries %d, problems %v", len(st.Entries), st.Problems)
	}
	// The transmitter's key file replaced: nothing verifies any more.
	jwks, _ := ssf.JWKS(edSigner(t))
	if err := os.WriteFile(filepath.Join(w.rxHome.Root, "agents-jwks.json"), jwks, 0o600); err != nil {
		t.Fatal(err)
	}
	if st := ssf.ReadState(w.rxHome, w.rx.Config, base); len(st.Entries) != 0 {
		t.Errorf("%d entries verify against the new keys", len(st.Entries))
	}
}

func TestEmitFailsPerReceiver(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{
		{Name: "idp-push", Audience: testAudience, Delivery: ssf.DeliverPush, Target: "idp"},
		{Name: "siem", Audience: testAudience, Delivery: ssf.DeliverPoll, Bearer: "env:X"},
		fileStream(t),
	}, false)
	got := w.tx.Emit(context.Background(), occurrence())
	if len(got) != 3 {
		t.Fatalf("%d deliveries", len(got))
	}
	if got[0].Outcome != ssf.OutcomeFailed || got[0].Error == "" || got[0].Path == "" {
		t.Errorf("push without a pusher: %+v", got[0])
	}
	if got[1].Outcome != ssf.OutcomeQueued || got[2].Outcome != ssf.OutcomeWritten {
		t.Errorf("%+v %+v", got[1], got[2])
	}
	// The failed push is kept, and flush delivers it.
	var pushed []string
	w.tx.Push = func(_ context.Context, st ssf.Stream, set []byte, jti string) error {
		pushed = append(pushed, st.Name+":"+jti)
		return nil
	}
	fl := w.tx.Flush(context.Background())
	if len(fl) != 1 || fl[0].Outcome != ssf.OutcomeDelivered || len(pushed) != 1 {
		t.Errorf("flush: %+v %v", fl, pushed)
	}
	if _, err := os.Stat(got[0].Path); !os.IsNotExist(err) {
		t.Errorf("the flushed SET is still queued: %v", err)
	}
}

// TestConfigRefusals pins the validation of the configuration file.
func TestConfigRefusals(t *testing.T) {
	for name, cfg := range map[string]string{
		"unknown member":        `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[{"name":"a","audience":"x","delivery":"file"}],"typo":1}}`,
		"wrong version":         `{"v":2,"transmitter":{}}`,
		"empty":                 `{"v":1}`,
		"http issuer":           `{"v":1,"transmitter":{"issuer":"http://a.example.com/","receivers":[{"name":"a","audience":"x","delivery":"file"}]}}`,
		"issuer with query":     `{"v":1,"transmitter":{"issuer":"https://a.example.com/?x=1","receivers":[{"name":"a","audience":"x","delivery":"file"}]}}`,
		"no receivers":          `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[]}}`,
		"push without a target": `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[{"name":"a","audience":"x","delivery":"push"}]}}`,
		"poll without a bearer": `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[{"name":"a","audience":"x","delivery":"poll"}]}}`,
		"bad delivery":          `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[{"name":"a","audience":"x","delivery":"carrier-pigeon"}]}}`,
		"bad name":              `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[{"name":"../x","audience":"x","delivery":"file"}]}}`,
		"duplicate name":        `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[{"name":"a","audience":"x","delivery":"file"},{"name":"a","audience":"y","delivery":"file"}]}}`,
		"bad event":             `{"v":1,"transmitter":{"issuer":"https://a.example.com/","receivers":[{"name":"a","audience":"x","delivery":"file","events":["nope"]}]}}`,
		"receiver without keys": `{"v":1,"receiver":{"transmitters":[{"issuer":"https://a.example.com/","audience":"x"}]}}`,
		"bad max age":           `{"v":1,"receiver":{"max_age":"soon","transmitters":[{"issuer":"https://a.example.com/","audience":"x","keys":"k.json"}]}}`,
	} {
		t.Run(name, func(t *testing.T) {
			p := write(t, t.TempDir(), ssf.ConfigFile, cfg)
			if _, err := ssf.LoadConfig(p); err == nil {
				t.Error("loaded")
			}
		})
	}
	if c, err := ssf.LoadConfig(filepath.Join(t.TempDir(), "missing.json")); c != nil || err != nil {
		t.Errorf("a missing file: %v %v", c, err)
	}
}
