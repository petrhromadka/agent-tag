package gateway

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// refuse answers a refusal and puts its reason and rule in the log record.
func refuse(w http.ResponseWriter, rec *LogRecord, d Deny) {
	rec.DenyReason, rec.DenyRule = d.Reason, d.Rule
	if d.Verdict == "" {
		d.Verdict = rec.Verdict // set once the proof has been checked
	}
	writeDeny(w, d)
}

// refuseError is refuse for an error that has no rule: no route, a body too
// large, an upstream that cannot be reached.
func refuseError(w http.ResponseWriter, rec *LogRecord, status int, errType, reason, message string) {
	refuse(w, rec, Deny{Status: status, ErrType: errType, Reason: reason, Message: message})
}

// refuseVerification answers a require-mode refusal of a verification result.
func refuseVerification(w http.ResponseWriter, rec *LogRecord, res Result) {
	reason := res.Reason
	if reason == "" {
		reason = res.Verdict
	}
	rec.DenyReason = reason
	writeRefusal(w, res)
}

// Values of LogRecord.ReceiptRoute.
const (
	ReceiptRouteAllow = "allow"
	ReceiptRouteDeny  = "deny"
)

// applyReceipt enforces the routes of the delegation receipt the launch runs
// under: a request whose path is outside them is refused in require mode, and
// in observe mode logged and counted as not enforced. A receipt without
// routes restricts none. It runs before applyPolicy, so that a request the
// receipt refuses is not counted against a policy rule or a quota.
func (b *base) applyReceipt(rec *LogRecord, res Result, path string) *Deny {
	if !res.OK() || res.Receipt == "" || len(res.ReceiptRoutes) == 0 {
		return nil
	}
	if tag.RoutesAllow(res.ReceiptRoutes, path) {
		rec.ReceiptRoute = ReceiptRouteAllow
		return nil
	}
	rec.ReceiptRoute = ReceiptRouteDeny
	if !b.require {
		return nil
	}
	msg := fmt.Sprintf("the delegation receipt of sub-agent %q allows only the routes %s, not %s", res.SubAgent, strings.Join(res.ReceiptRoutes, ", "), path)
	return &Deny{Status: http.StatusForbidden, ErrType: "permission_error", Reason: DenyReceiptRoute, Message: msg, Rule: res.Receipt}
}

// Values of LogRecord.ScopeRoute.
const (
	ScopeRouteAllow = "allow"
	ScopeRouteDeny  = "deny"
)

// applyScope holds the route of a request against the tool scope of the tag
// (and of the receipt the launch runs under): the "hosts" matchers judge the
// host of the route's upstream, the "mcp_servers" matchers the server a
// "/mcp/<server>/" route names. The other matchers judge tool calls, which
// the gateway does not see. A refusal applies in require mode; in observe
// mode it is logged and counted as not enforced. route is nil for the
// ext_authz endpoint, which does not know the upstream: only the MCP server
// of the path is judged there.
func (b *base) applyScope(rec *LogRecord, res Result, route *Route, path string) *Deny {
	if !res.OK() || len(res.Scopes) == 0 {
		return nil
	}
	host, server := "", mcpServerOf(path)
	if route != nil {
		host = route.Upstream.Hostname()
		if s := mcpServerOf(route.Prefix); s != "" {
			server = s
		}
	}
	for _, ref := range res.Scopes {
		v := approval.CheckRoute(ref.Scope, host, server)
		if v == nil {
			continue
		}
		rec.ScopeRoute, rec.ScopeMatcher, rec.ScopeBy = ScopeRouteDeny, v.Key(), ref.By
		if !b.require {
			return nil
		}
		msg := fmt.Sprintf("the tool scope of the %s does not allow this route (%s: %s)", ref.By, v.Key(), v.Detail())
		return &Deny{Status: http.StatusForbidden, ErrType: "permission_error", Reason: DenyToolScope, Message: msg, Rule: v.Key()}
	}
	if len(res.Scopes) > 0 && (host != "" || server != "") {
		rec.ScopeRoute = ScopeRouteAllow
	}
	return nil
}

// mcpServerOf returns the server a path "/mcp/<server>/..." names, "" for any
// other path.
func mcpServerOf(path string) string {
	rest, ok := strings.CutPrefix(path, "/mcp/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// applyPolicy evaluates the policy for a request with a valid proof, records
// the outcome in rec and returns the refusal when the request is to be
// refused: a denial refuses only in require mode; in observe mode it is
// logged and counted as not enforced.
func (b *base) applyPolicy(rec *LogRecord, res Result, path string) *Deny {
	pol := b.policy.Load()
	if pol == nil || !res.OK() {
		return nil
	}
	d := pol.Eval(res, path)
	rec.Policy, rec.PolicyRule = d.Action, d.Rule
	if !d.Denied() {
		return nil
	}
	rec.PolicyReason = d.Reason
	if !b.require {
		return nil
	}
	return policyDeny(d)
}

// policyDeny is the refusal of a denying policy decision.
func policyDeny(d PolicyDecision) *Deny {
	msg := "the gateway policy does not allow this request: " + d.Reason
	if d.Message != "" {
		msg += ". " + d.Message
	}
	return &Deny{Status: http.StatusForbidden, ErrType: "permission_error", Reason: DenyPolicy, Message: msg, Rule: d.Rule, Fix: d.Message}
}

// applyQuota counts the request against the quota rules of the policy that
// match it, records the outcome in rec and returns the check (nil when no
// quota applies). It returns the refusal when a quota is used up and the
// gateway is in require mode; in observe mode the excess is logged and
// counted as not enforced. It must run after applyPolicy, so that a request
// the policy refuses uses no quota.
func (b *base) applyQuota(rec *LogRecord, res Result, path string, now time.Time) (*QuotaCheck, *Deny) {
	pol := b.policy.Load()
	if pol == nil || !res.OK() {
		return nil, nil
	}
	rules := pol.QuotaRules(res, path)
	if len(rules) == 0 {
		return nil, nil
	}
	c := b.limiter.Admit(rules, res, now, b.require)
	rec.Quota, rec.QuotaUse = QuotaOK, c.Uses
	if !c.Exceeded {
		return c, nil
	}
	rec.Quota, rec.QuotaRule, rec.QuotaLimit = QuotaExceeded, c.Rule, c.Limit
	rec.RetryAfter = retryAfterSeconds(c.RetryAfter)
	if !b.require {
		return c, nil
	}
	return c, quotaDeny(c, rules)
}

// quotaDeny is the 429 for a quota that is used up.
func quotaDeny(c *QuotaCheck, rules []*QuotaRule) *Deny {
	var q *QuotaRule
	for _, r := range rules {
		if r.ID == c.Rule {
			q = r
		}
	}
	var what string
	switch {
	case q == nil:
		what = "the quota"
	case c.Limit == QuotaLimitTokens:
		what = fmt.Sprintf("the budget of %d tokens a day", q.TokensPerDay)
	default:
		what = fmt.Sprintf("the limit of %d requests a minute", q.RequestsPerMinute)
	}
	msg := fmt.Sprintf("quota %s exceeded: %s is used up. Retry in %d seconds", c.Rule, what, retryAfterSeconds(c.RetryAfter))
	fix := ""
	if c.Message != "" {
		msg += ". " + c.Message
		fix = c.Message
	}
	return &Deny{Status: http.StatusTooManyRequests, ErrType: "rate_limit_error", Reason: DenyQuota, Message: msg, Rule: c.Rule, Fix: fix, RetryAfter: c.RetryAfter}
}
