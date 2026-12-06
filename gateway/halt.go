package gateway

import (
	"net/http"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// DenyHalted is the reason of a refusal while an emergency halt order is in
// force (docs/halt.md).
const DenyHalted = "halted"

// HaltOrder is an emergency halt order that covers a request: its id and the
// reason its signer gave.
type HaltOrder struct {
	ID     string
	Reason string
}

// HaltFunc says whether a halt order covers the agents of an owner key. kid is
// the owner key of the request's tag, as far as the request says (empty when
// it names none); an order for every agent covers a request whatever its kid.
// It returns nil when nothing is halted. It is asked for every request, so it
// must be cheap when no order exists.
type HaltFunc func(kid string) *HaltOrder

// applyHalt refuses a request while a halt order covers it, in observe mode
// and in require mode alike: a halt is the operator's stop, not a policy that
// the mode softens. The answer is 503 with the reason "halted" and the order's
// id as the rule, so a client and a log shipper can tell it from an outage.
func (b *base) applyHalt(rec *LogRecord, res Result) *Deny {
	if b.halt == nil {
		return nil
	}
	kid := res.KID
	if kid == "" {
		kid, _ = tag.KeyIDFromTagID(res.TagID)
	}
	o := b.halt(kid)
	if o == nil {
		return nil
	}
	rec.Halt = o.ID
	msg := "an emergency halt is in force (" + o.ID + "): this gateway forwards no requests until a person clears it"
	if o.Reason != "" {
		msg += ". Reason: " + o.Reason
	}
	return &Deny{Status: http.StatusServiceUnavailable, ErrType: "api_error", Reason: DenyHalted, Message: msg, Rule: o.ID}
}
