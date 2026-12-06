package gateway

import (
	"fmt"
	"net/http"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/authzen"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// applyAuthZEN asks the policy decision point that the policy names (AuthZEN
// 1.0, docs/authzen.md) whether the agent may send this request, for a
// request with a valid proof that the tool scope and the policy rules let
// through. It records the answer in rec and returns the
// refusal when the request is to be refused: a denial, or a PDP that cannot
// answer while on_error is deny, refuses only in require mode; in observe mode
// it is logged and the request is forwarded. route is nil for the ext_authz
// endpoint, which does not know the upstream.
func (b *base) applyAuthZEN(rec *LogRecord, res Result, route *Route, r *http.Request, path string) *Deny {
	pol := b.policy.Load()
	if pol == nil || pol.authzen == nil || !res.OK() {
		return nil
	}
	rt := authzen.Route{Method: r.Method, Path: path, MCPServer: mcpServerOf(path)}
	if route != nil {
		rt.Host = route.Upstream.Hostname()
		if s := mcpServerOf(route.Prefix); s != "" {
			rt.MCPServer = s
		}
	}
	agent := authzen.Agent{TagID: res.TagID, Owner: res.Owner, OwnerKey: tag.ShortKeyID(res.KID), Name: res.Agent, Kind: res.Kind,
		Purpose: res.Purpose, Receipt: res.Receipt, ReceiptDepth: res.ChainDepth, SubAgent: res.SubAgent}
	facts := authzen.Facts{Source: authzen.SourceGateway, Verdict: res.Verdict, Scope: rec.ScopeRoute, ScopeMatcher: rec.ScopeMatcher,
		LaunchID: res.LaunchID, Host: b.host, Frameworks: framework.Default().Verdict(res.Verdict, res.Reason).IDs()}
	out := pol.authzen.Evaluate(r.Context(), agent.RouteRequest(rt, facts))
	rec.AuthZEN, rec.AuthZENCached = out.State(), out.Cached
	rec.AuthZENReason, _ = audit.Clean(out.Reason, audit.MaxSummary)
	if out.Allowed || !b.require {
		return nil
	}
	if out.Err != nil {
		msg := fmt.Sprintf("the policy decision point could not be asked and on_error is deny (%s)", rec.AuthZENReason)
		return &Deny{Status: http.StatusServiceUnavailable, ErrType: "api_error", Reason: DenyAuthZENError, Message: msg}
	}
	msg := "the policy decision point denied this request"
	if rec.AuthZENReason != "" {
		msg += ": " + rec.AuthZENReason
	}
	return &Deny{Status: http.StatusForbidden, ErrType: "permission_error", Reason: DenyAuthZEN, Message: msg}
}
