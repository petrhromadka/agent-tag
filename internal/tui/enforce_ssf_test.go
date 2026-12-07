package tui

import (
	"strings"
	"testing"
	"time"
)

// A stop that a received Shared Signals event caused says so, in the column and in the detail, without
// repeating the event name.
func TestEnforceReasonOfSharedSignals(t *testing.T) {
	a := &Agent{Class: ClassMine, Enforce: &Enforced{Time: testNow.Add(-5 * time.Second), Action: "stop", Outcome: "terminated",
		Reason: "ssf:session-revoked", Detail: "SSF: session-revoked from https://idp.example.com/: Land speed violation"}}
	if got := a.enforceWord(); got != "Shared Signals: session revoked: terminated" {
		t.Errorf("column: %q", got)
	}
	p := &painter{now: testNow, th: ThemeByName("mono")}
	var because string
	for _, l := range p.enforceLines(a) {
		if l.label == "because" {
			because = l.value
		}
	}
	if because != "SSF: session-revoked from https://idp.example.com/: Land speed violation" || strings.Count(because, "session-revoked") != 1 {
		t.Errorf("because: %q", because)
	}
}
