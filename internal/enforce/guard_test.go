package enforce

import (
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

func findings(n int, reason string) []Finding {
	out := make([]Finding, n)
	for i := range out {
		out[i] = Finding{Reason: reason, Row: &reconcile.Row{PID: 100 + i}}
	}
	return out
}

func TestGuardCheck(t *testing.T) {
	for _, c := range []struct {
		name      string
		g         Guard
		in        []Finding
		verified  int
		allowed   int
		suspended string // the reason, "" for none
		held      int
	}{
		{"no findings", Guard{MaxStops: 10}, nil, 5, 0, "", 0},
		{"under the cap", Guard{MaxStops: 10}, findings(10, "revoked"), 10, 10, "", 0},
		{"over the cap", Guard{MaxStops: 5}, findings(20, "revoked"), 20, 5, ReasonMaxStops, 15},
		{"no cap", Guard{}, findings(50, "revoked"), 50, 50, "", 0},
		{"every tag expired in one pass", Guard{MaxStops: 10}, findings(20, "expired"), 20, 0, ReasonClockJump, 20},
		{"more than half of the verified expired", Guard{MaxStops: 10}, findings(6, "expired"), 11, 0, ReasonClockJump, 6},
		{"exactly half is an ordinary expiry", Guard{MaxStops: 10}, findings(5, "expired"), 10, 5, "", 0},
		{"two agents are an ordinary expiry", Guard{MaxStops: 10}, findings(2, "expired"), 2, 2, "", 0},
		{"the clock guard is off", Guard{MaxStops: 5, NoClockGuard: true}, findings(20, "expired"), 20, 5, ReasonMaxStops, 15},
		{"revoked agents are not a clock jump", Guard{MaxStops: 10}, findings(8, "revoked"), 8, 8, "", 0},
		{"a clock jump holds the revoked ones too", Guard{MaxStops: 10}, append(findings(8, "expired"), findings(1, "revoked")...), 9, 0, ReasonClockJump, 9},
	} {
		allowed, s := c.g.Check(c.in, c.verified)
		if len(allowed) != c.allowed {
			t.Errorf("%s: %d allowed, want %d", c.name, len(allowed), c.allowed)
		}
		switch {
		case c.suspended == "" && s != nil:
			t.Errorf("%s: suspended: %+v", c.name, s)
		case c.suspended != "" && (s == nil || s.Reason != c.suspended || len(s.Held) != c.held || s.Detail == ""):
			t.Errorf("%s: suspension %+v, want %s holding %d", c.name, s, c.suspended, c.held)
		}
		if s != nil && len(allowed)+len(s.Held) != len(c.in) {
			t.Errorf("%s: %d allowed and %d held of %d findings", c.name, len(allowed), len(s.Held), len(c.in))
		}
	}
}

// An emergency halt is never held back: a person ordered it, and it is the
// answer to a threat, not a bulk judgement of agent-tag's.
func TestGuardNeverHoldsBackAHalt(t *testing.T) {
	in := append(findings(30, ReasonHalted), findings(12, "expired")...)
	allowed, s := (Guard{MaxStops: 5}).Check(in, 12)
	halted := 0
	for _, f := range allowed {
		if f.Reason == ReasonHalted {
			halted++
		}
	}
	if halted != 30 || s == nil || s.Reason != ReasonClockJump || len(s.Held) != 12 {
		t.Errorf("%d of 30 halted agents allowed, suspension %+v", halted, s)
	}
	allowed, s = (Guard{MaxStops: 5}).Check(append(findings(30, ReasonHalted), findings(9, "revoked")...), 39)
	if len(allowed) != 35 || s == nil || s.Reason != ReasonMaxStops || len(s.Held) != 4 {
		t.Errorf("%d allowed, suspension %+v", len(allowed), s)
	}
	if !strings.Contains(s.Detail, "--max-stops") {
		t.Errorf("the detail does not name the flag: %q", s.Detail)
	}
}

func TestVerified(t *testing.T) {
	for _, c := range []struct {
		row  reconcile.Row
		want bool
	}{
		{reconcile.Row{Role: reconcile.RoleAgent, Verdict: reconcile.Verified}, true},
		{reconcile.Row{Role: reconcile.RoleAgent, Verdict: reconcile.OtherOwner}, true},
		{reconcile.Row{Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid, Reason: reconcile.ReasonExpired}, true},
		{reconcile.Row{Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid, Reason: reconcile.ReasonRevoked}, false},
		{reconcile.Row{Role: reconcile.RoleAgent, Verdict: reconcile.Untagged}, false},
		{reconcile.Row{Role: reconcile.RoleDescendant, Verdict: reconcile.Verified}, false},
	} {
		if got := Verified(&c.row); got != c.want {
			t.Errorf("%+v: %v, want %v", c.row, got, c.want)
		}
	}
}
