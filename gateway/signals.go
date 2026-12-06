package gateway

import (
	"net/http"
	"time"
)

// DenySignal is the reason of a refusal because a Shared Signals event that
// this machine received revokes the agent's tag or session
// (docs/shared-signals.md).
const DenySignal = "ssf-revoked"

// SignalQuery is the agent of a request that has a valid proof, as far as the
// gateway knows it.
type SignalQuery struct {
	TagID    string
	LaunchID string
	// Links are the links of the agent's tag (spiffe_id, entra_agent_id).
	Links map[string]string
	// Launched is when the launch certificate was issued, which is when the
	// session started; zero when the request has no launch.
	Launched time.Time
}

// SignalOrder is a received Shared Signals event that revokes an agent: what
// it says, and who sent it.
type SignalOrder struct {
	// Event is the name of the event (session-revoked, credential-change, ...),
	// Issuer the transmitter, JTI the id of the SET.
	Event, Issuer, JTI string
	Reason             string
}

// SignalFunc says whether a received Shared Signals event revokes the agent of
// a request; nil when none does. It is asked for every request that names a
// tag, so it must be cheap.
type SignalFunc func(SignalQuery) *SignalOrder

// applySignal refuses a request of an agent that a received Shared Signals
// event revokes: 403 with the reason ssf-revoked, in observe mode and in
// require mode alike, like a halt: the event is somebody else's decision to
// stop the agent, not a policy that the mode softens.
func (b *base) applySignal(rec *LogRecord, res Result) *Deny {
	if b.signals == nil || res.TagID == "" {
		return nil
	}
	o := b.signals(SignalQuery{TagID: res.TagID, LaunchID: res.LaunchID, Links: res.Links, Launched: res.LaunchIssued})
	if o == nil {
		return nil
	}
	rec.Signal = o.JTI
	msg := "a Shared Signals event revokes this agent: " + o.Event + " from " + o.Issuer
	if o.Reason != "" {
		msg += " (" + o.Reason + ")"
	}
	return &Deny{Status: http.StatusForbidden, ErrType: "permission_error", Reason: DenySignal, Message: msg, Rule: o.JTI}
}
