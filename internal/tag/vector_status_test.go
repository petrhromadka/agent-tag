package tag

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
)

// The status list worked example in docs/spec.md (section 5.1): the section
// 4.5 key signs the draft's own 16 entry list (draft-ietf-oauth-status-list,
// section 4.1, bytes b9 a3), and a tag of that key points at entry 3 of it.
const (
	vectorStatusURI     = "https://agents.example.com/release/status/1"
	vectorStatusPayload = `{"sub":"https://agents.example.com/release/status/1","iat":1800000000,"ttl":86400,"status_list":{"bits":1,"lst":"eNrbuRgAAhcBXQ"},"agent_tag":{"seq":1}}`
	vectorStatusList    = "eyJhbGciOiJFZERTQSIsInR5cCI6InN0YXR1c2xpc3Qrand0Iiwia2lkIjoiNTY0NzVhYTc1NDYzNDc0YzAyODVkZjVkYmYyYmNhYjcifQ.eyJzdWIiOiJodHRwczovL2FnZW50cy5leGFtcGxlLmNvbS9yZWxlYXNlL3N0YXR1cy8xIiwiaWF0IjoxODAwMDAwMDAwLCJ0dGwiOjg2NDAwLCJzdGF0dXNfbGlzdCI6eyJiaXRzIjoxLCJsc3QiOiJlTnJidVJnQUFoY0JYUSJ9LCJhZ2VudF90YWciOnsic2VxIjoxfX0.HSStWl1YYzO4Pl8NM9sxuy6oYRwmv4CmjPh0WX8idy0ZsGDpM40ahVpualLh0NWcxHLMoIObheM-OeQzrCRNAA"
)

func TestSpecVectorStatusList(t *testing.T) {
	priv, pub := vectorKey(t)
	// The "lst" is the draft's own, not what this encoder would produce: the
	// compressed form is not unique, any DEFLATE of the bytes is as good.
	token, err := statuslist.Sign(priv, Fingerprint(pub), statuslist.Claims{
		Sub: vectorStatusURI, Iat: 1800000000, TTL: 86400,
		StatusList: statuslist.ListClaim{Bits: 1, LST: "eNrbuRgAAhcBXQ"},
		AgentTag:   &statuslist.Ext{Seq: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if body, _ := b64.DecodeString(strings.Split(token, ".")[1]); string(body) != vectorStatusPayload {
		t.Fatalf("payload %s", body)
	}
	if token != vectorStatusList {
		t.Fatalf("status list differs from the spec vector:\n%s", token)
	}
	trust := TrustSet{}
	if err := trust.Add(pub); err != nil {
		t.Fatal(err)
	}
	got, err := ParseStatusList(vectorStatusList, trust)
	if err != nil {
		t.Fatalf("vector does not verify: %v", err)
	}
	if hex.EncodeToString(got.List().Bytes()) != "b9a3" || got.Seq() != 1 || got.Sub != vectorStatusURI {
		t.Fatalf("vector content: %+v", got.Claims)
	}
	// Entries 0, 3, 4, 5, 7, 8, 9, 13 and 15 are INVALID in the draft's list; a
	// tag that points at entry 3 is revoked, one that points at entry 1 is not.
	f := &fixture{pub: pub, priv: priv, kid: Fingerprint(pub), trust: trust, now: time.Unix(1800000100, 0)}
	for idx, revoked := range map[int64]bool{0: true, 1: false, 2: false, 3: true, 6: false, 10: false, 13: true, 14: false} {
		token := f.issue(t, func(p *Payload) { p.Status = statuslist.NewClaim(vectorStatusURI, idx) })
		_, err := Verify(token, trust, VerifyOptions{Now: f.now, Statuses: statuslist.Lists{got}})
		if revoked != errors.Is(err, ErrRevoked) || (err != nil && !revoked) {
			t.Errorf("entry %d: revoked=%v, got %v", idx, revoked, err)
		}
	}
}
