package gateway

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/httpsig"
)

// DenyReasonHeader is the response field that names why the gateway refused
// a request. Its value is the same short word as the "reason" member of the
// JSON body, so a client or a log shipper can group refusals without parsing
// the body.
const DenyReasonHeader = "Agent-Tag-Deny-Reason"

// Reasons of a refusal that are not a verification reason (those are the
// Reason constants of verify.go and "untagged").
const (
	DenyUntagged     = "untagged"
	DenyPolicy       = "policy-denied"
	DenyReceiptRoute = "receipt-route"
	DenyToolScope    = "tool-scope"
	DenyAuthZEN      = "authzen-denied"
	DenyAuthZENError = "authzen-error"
	DenyQuota        = "quota-exceeded"
	DenyNoRoute      = "no-route"
	DenyBodyTooLarge = "body-too-large"
	DenyBodyRead     = "body-unreadable"
	DenyBadPath      = "bad-path"
	DenyUpstream     = "upstream-error"
)

// Deny is everything about one refusal: the HTTP answer, the JSON body and
// what goes to the log. Every refusal and every error the gateway answers
// itself is a Deny.
type Deny struct {
	Status  int
	ErrType string // the error.type of the body: permission_error, invalid_request_error, ...
	Reason  string // the short word of the Agent-Tag-Deny-Reason header and the body
	Message string // the human readable message, without the "agent-tag gateway: " prefix
	Verdict string // verification verdict; empty is written as "none"
	Rule    string // the policy or quota rule that decided; empty when none did
	Fix     string // what the client or its operator can do; empty uses the default of the reason
	// RetryAfter, when positive, is sent as the Retry-After field in whole
	// seconds, rounded up.
	RetryAfter time.Duration
}

// denyBody is the JSON body of every refusal. The "error" member has the
// shape that Anthropic and OpenAI clients read (type, code, message), so an
// SDK shows error.message; verdict, reason, rule and fix are what agent-tag
// adds, for people and scripts.
type denyBody struct {
	Type    string      `json:"type"`
	Error   errorDetail `json:"error"`
	Verdict string      `json:"verdict"`
	Reason  string      `json:"reason"`
	Rule    string      `json:"rule,omitempty"`
	Fix     string      `json:"fix,omitempty"`
}

type errorDetail struct {
	Type    string `json:"type"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

var codeReplacer = strings.NewReplacer("-", "_", ":", "_")

// DenyCode returns the error.code of the body for a reason: the reason with
// "agent_tag_" in front and "_" for "-" and ":".
func DenyCode(reason string) string { return "agent_tag_" + codeReplacer.Replace(reason) }

// writeDeny answers with the JSON body and fields of a refusal. A 401 also
// asks for a proof with Accept-Signature, and a 429 or a positive RetryAfter
// sets Retry-After.
func writeDeny(w http.ResponseWriter, d Deny) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set(DenyReasonHeader, d.Reason)
	if d.Status == http.StatusUnauthorized {
		h.Set("Accept-Signature", httpsig.AcceptSignature())
	}
	if d.RetryAfter > 0 {
		h.Set("Retry-After", strconv.FormatInt(retryAfterSeconds(d.RetryAfter), 10))
	}
	verdict := d.Verdict
	if verdict == "" {
		verdict = "none"
	}
	fix := d.Fix
	if fix == "" {
		fix = defaultFix(d.Reason)
	}
	w.WriteHeader(d.Status)
	_ = json.NewEncoder(w).Encode(denyBody{
		Type: "error",
		Error: errorDetail{
			Type: d.ErrType, Code: DenyCode(d.Reason), Message: "agent-tag gateway: " + d.Message,
		},
		Verdict: verdict, Reason: d.Reason, Rule: d.Rule, Fix: fix,
	})
}

// retryAfterSeconds rounds a wait up to whole seconds, at least 1.
func retryAfterSeconds(d time.Duration) int64 {
	s := int64((d + time.Second - 1) / time.Second)
	if s < 1 {
		s = 1
	}
	return s
}

// writeError answers with a JSON error that has no verification outcome to
// report (the request was refused before or apart from verification).
func writeError(w http.ResponseWriter, status int, errType, reason, message string) {
	writeDeny(w, Deny{Status: status, ErrType: errType, Reason: reason, Message: message})
}

// writeRefusal answers a require-mode refusal of a verification result.
func writeRefusal(w http.ResponseWriter, res Result) {
	reason, msg := res.Reason, res.Verdict
	if reason == "" {
		reason = res.Verdict
	} else {
		msg += " (" + res.Reason + ")"
	}
	writeDeny(w, Deny{Status: res.Status(), ErrType: "permission_error", Reason: reason, Message: msg + ": " + res.Detail, Verdict: res.Verdict})
}

// defaultFix is the advice of the body for a reason when the operator wrote
// none. It says what to change, not what the gateway saw: the detail of a
// verification failure is already in the message.
func defaultFix(reason string) string {
	if f, ok := fixes[reason]; ok {
		return f
	}
	return ""
}

var fixes = map[string]string{
	DenyUntagged:                "Start the agent with 'agent-tag run --proxy' so the sidecar signs each model API request, or ask the gateway operator for a route that does not need a proof.",
	ReasonMalformed:             "The proof fields could not be read. Update agent-tag on the host that runs the agent and start the agent again with 'agent-tag run --proxy'.",
	ReasonDigestMismatch:        "The body changed after it was signed. Something between the sidecar and the gateway rewrote it; send the request as the sidecar signed it.",
	ReasonStale:                 "The signature is older than the gateway accepts or dated in the future. Check the clock of the host that runs the agent.",
	ReasonUnknownTag:            "No key the gateway trusts signed this tag. Ask the gateway operator to trust the owner's public key (--pub or a registry).",
	ReasonBadSignature:          "The tag signature does not verify. Issue the tag again and start the agent again.",
	ReasonExpired:               "The tag has expired. Issue a new tag and start the agent again.",
	ReasonNotYetValid:           "The tag is not valid yet. Check the clock of the host that runs the agent.",
	ReasonRevoked:               "The owner revoked this tag. Start the agent again with a new tag.",
	ReasonBindingHost:           "The tag is bound to other hosts. Run the agent on a host the tag names, or issue a tag for this host.",
	ReasonBindingLaunch:         "The tag does not allow this way of launching. Issue a tag that allows it, or launch the agent the way the tag says.",
	ReasonRevocationsStale:      "The gateway's revocation list is older than the owner requires. The operator should publish a fresh list and reload the gateway.",
	ReasonLaunchCertInvalid:     "The launch certificate does not verify or is for another tag. Start the agent again with 'agent-tag run --proxy'.",
	ReasonLaunchCertExpired:     "The launch certificate has expired. Start the agent again to get a new one.",
	ReasonDelegationInvalid:     "The device delegation does not verify. Issue the delegation again and start the agent again.",
	ReasonDelegationExpired:     "The device delegation has expired. Issue a new delegation.",
	ReasonDelegationRevoked:     "The device delegation was revoked. Ask the owner for a new one.",
	ReasonUndelegatedDevice:     "No delegation covers this device, tag and host. Ask the owner to delegate it.",
	ReasonSignatureInvalid:      "The request signature does not verify. If a TLS terminator or another proxy sits in front of the gateway, the operator must set --public-url to the URL the agent signs for.",
	ReasonReplay:                "This exact signed request was seen before. Do not resend a request as it is; let the sidecar sign every attempt again.",
	ReasonNonceCacheFull:        "The gateway cannot track more requests right now. Retry shortly; the operator can raise --max-nonces.",
	ReasonVerifierUnavailable:   "The gateway has no usable trust data right now. Retry shortly; the operator should check the gateway's log.",
	ReasonReceiptMissing:        "The launch runs under delegation receipts but none came with the request. Start the sub-agent again with 'agent-tag run --receipt <receipt> --proxy ...'.",
	ReasonReceiptMalformed:      "A delegation receipt could not be read. Update agent-tag on the host that runs the sub-agent and start it again with 'agent-tag run --receipt <receipt> --proxy ...'.",
	ReasonReceiptUntrustedKey:   "No key the gateway trusts signed a receipt. Ask the gateway operator to trust the owner's public key (--pub or a registry).",
	ReasonReceiptBadSignature:   "A receipt signature does not verify. Ask the owner to issue the receipt again.",
	ReasonReceiptExpired:        "A receipt of the chain has expired. Ask the owner for a new receipt and start the sub-agent again.",
	ReasonReceiptNotYetValid:    "A receipt of the chain is not valid yet. Check the clock of the host that runs the sub-agent.",
	ReasonReceiptRevoked:        "The owner revoked a receipt of the chain. Ask the owner for a new receipt and start the sub-agent again.",
	ReasonReceiptHost:           "A receipt is bound to other hosts. Run the sub-agent on a host the receipt names, or ask for a receipt for this host.",
	ReasonReceiptStatusUnusable: "The status list of a receipt cannot be used. The gateway operator should pull the owner's current status list and reload the gateway.",
	ReasonReceiptWidened:        "A receipt of the chain grants more than its parent. Ask the owner to issue it again with 'agent-tag receipt issue'; a receipt can only narrow its parent.",
	ReasonReceiptScopeWidened:   "A receipt of the chain allows more tools than its parent. Ask the owner to issue it again with 'agent-tag receipt issue --scope'; a receipt can only narrow the scope of its parent.",
	ReasonReceiptOutlives:       "A receipt of the chain ends after its parent. Ask the owner to issue it again with a shorter --ttl.",
	ReasonReceiptPrincipal:      "A receipt of the chain is for another owner or key than the tag. Ask the owner to issue it under the tag's own key.",
	ReasonReceiptDepth:          "The chain of receipts is longer than a receipt in it allows. Ask the owner for a receipt higher up the chain.",
	ReasonReceiptParentMismatch: "The receipts are not a chain under this tag: one is missing, out of order or for another parent. Start the sub-agent again with 'agent-tag run --receipt <the last receipt>'.",
	ReasonReceiptChainMismatch:  "The receipts do not hash to the chain the launch certificate names. Start the sub-agent again.",
	DenyReceiptRoute:            "The receipt of this sub-agent does not allow this route. Ask the owner for a receipt that names it, or send the request to a route the receipt allows.",
	DenySignal:                  "A Shared Signals event (CAEP or RISC) that this machine received revokes this agent: the owner, or the identity provider, revoked its tag or its session. Start the agent again with a new tag, or ask the gateway operator to clear the event ('agent-tag ssf clear').",
	DenyHalted:                  "A person stopped the agents with an emergency halt. Wait until they clear it ('agent-tag halt --clear' on the gateway's host or the agent's), and retry then.",
	DenyToolScope:               "The tool scope signed in the tag (or in the receipt of this sub-agent) does not allow this host or MCP server. Ask the owner for a tag or a receipt whose scope covers it.",
	DenyPolicy:                  "The gateway policy does not allow this owner, agent and purpose on this route. Ask the gateway operator to allow it in the policy file.",
	DenyAuthZEN:                 "The policy decision point the gateway asks (AuthZEN) denied this request; its reason is in the message. Ask the gateway operator, who runs that service, to change its policy.",
	DenyAuthZENError:            "The gateway could not get an answer from its policy decision point (AuthZEN) and is set to deny then. Retry shortly; the operator should check that service.",
	DenyApproval:                "A person with an approver key must approve this route: they run 'agent-tag approve <request id>' (the id is in the message). Retry after that.",
	DenyQuota:                   "Wait for the time in Retry-After, or ask the gateway operator for a larger quota.",
	DenyNoRoute:                 "This path is not one of the gateway's routes. Check the base URL of the agent.",
	DenyBodyTooLarge:            "Send a smaller request, or ask the gateway operator to raise --max-body.",
	DenyBodyRead:                "The body could not be read in full. Retry the request.",
	DenyBadPath:                 "The request path cannot be forwarded. Remove . and .. segments and send a plain path.",
	DenyUpstream:                "The gateway could not reach the model provider. Retry shortly.",
}
