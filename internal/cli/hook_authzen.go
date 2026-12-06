package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/authzen"
	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Verdicts the hook puts in the context of an AuthZEN request: the tag the
// call belongs to was verified, or it is not one the hook can vouch for.
const (
	hookVerified   = "verified"
	hookUntagged   = "untagged"
	hookClaimBad   = "claim-invalid"
	untaggedSubjID = "untagged"
)

// authzenAgent describes the agent of a call to a policy decision point: the
// claims of its tag when the hook can verify them, the bare tag id when it
// cannot, and the verdict that says which.
func (a *App) authzenAgent(h *hookTag, rec *audit.Record) (authzen.Agent, string) {
	ag := authzen.Agent{TagID: rec.TagID, Kind: rec.Kind}
	if ag.TagID == "" {
		ag.TagID = untaggedSubjID
	}
	if h == nil {
		return ag, hookUntagged
	}
	if err := h.verify(); err != nil {
		a.errorf("note: hook: the claims of tag %s were not sent to the AuthZEN policy decision point: %v", h.tag.ID, err)
		return ag, hookClaimBad
	}
	t := h.tag
	ag = authzen.Agent{TagID: t.ID, Owner: t.Owner, OwnerKey: tag.ShortKeyID(t.KID), Name: t.Agent, Kind: t.Kind, Purpose: t.Purpose}
	if h.rcpt != nil {
		ag.Receipt, ag.ReceiptDepth, ag.SubAgent = h.rcpt.ID, h.rcpt.Depth, h.rcpt.Agent
	}
	return ag, hookVerified
}

// authzenCall asks the AuthZEN policy decision point of the hook policy about
// a tool call that the deny rules and the scope let through, fills the
// record's authzen members and, in enforce mode (scope_mode), the decision,
// and returns the text to refuse the call with. A PDP that cannot answer
// is a refusal when on_error is deny (the default), a pass when it is allow;
// the record says "error" either way.
func (a *App) authzenCall(pol *approval.HookPolicy, h *hookTag, scoped bool, call audit.Call, rec *audit.Record, stateDir string) string {
	if pol == nil || pol.AuthZEN == nil {
		return ""
	}
	cfg := pol.AuthZEN
	cl, err := authzen.NewClient(*cfg, authzen.WithCache(authzen.FileCache{Dir: filepath.Join(stateDir, "authzen-cache")}))
	if err != nil { // ParsePolicy checked the configuration
		a.errorf("note: hook: the AuthZEN policy decision point was not asked: %v", err)
		return ""
	}
	ag, verdict := a.authzenAgent(h, rec)
	f := authzen.Facts{Source: authzen.SourceHook, Verdict: verdict, LaunchID: rec.LaunchID, Host: rec.Host,
		Scope: rec.Scope, ScopeMatcher: rec.ScopeMatcher, Frameworks: framework.Default().Verdict(verdict, "").IDs()}
	if f.Scope == "" && scoped {
		f.Scope = "allow"
	}
	out := cl.Evaluate(context.Background(), ag.ToolRequest(authzen.ToolCall{
		Tool: rec.Tool, Class: rec.Class, MCPServer: rec.MCPServer, MCPTool: rec.MCPTool, Summary: rec.Summary}, f))
	rec.AuthZEN, rec.AuthZENCached = out.State(), out.Cached
	rec.AuthZENReason, _ = audit.Clean(out.Reason, audit.MaxSummary)
	if out.Allowed {
		return ""
	}
	// A refusal: the PDP denied, or could not answer and on_error is deny.
	if !pol.ScopeEnforced() {
		if out.Err == nil {
			rec.AuthZEN = audit.AuthZENWouldDeny
		}
		return ""
	}
	rec.Decision = audit.DeniedAuthZEN
	var b strings.Builder
	if out.Err != nil {
		fmt.Fprintf(&b, "agent-tag: this tool call was not run: the AuthZEN policy decision point could not be asked and on_error is deny (%s).\n", rec.AuthZENReason)
	} else {
		b.WriteString("agent-tag: this tool call was not run: the AuthZEN policy decision point denied it")
		if rec.AuthZENReason != "" {
			b.WriteString(": " + rec.AuthZENReason)
		}
		b.WriteString(".\n")
	}
	fmt.Fprintf(&b, "  call:    %s: %s\n", call.Tool, approval.Detail(call))
	if out.Err != nil {
		b.WriteString("An administrator's hook policy asks that service about every call; ask them to check it, or to set on_error to allow.\n")
	} else {
		b.WriteString("An administrator's policy decision point denies it; ask them to change its policy.\n")
	}
	return b.String()
}

// authzenLaunch asks the AuthZEN policy decision point of the hook policy
// whether a verified agent may start, when the policy's authzen member says
// launch: true. In enforce mode (scope_mode) a denial, or a PDP that cannot
// answer while on_error is deny, refuses the launch with the PDP's reason; in
// report mode the launch goes on and a note says what the PDP answered.
func (a *App) authzenLaunch(t *tag.Tag, mode, program, host string) error {
	pol, err := hookPolicy()
	if err != nil {
		a.errorf("note: the hook policy was not applied: %v", err)
	}
	if pol == nil || pol.AuthZEN == nil || !pol.AuthZEN.Launch {
		return nil
	}
	dir, err := marker.Dir()
	if err != nil {
		a.errorf("note: the AuthZEN policy decision point was not asked: %v", err)
		return nil
	}
	cl, err := authzen.NewClient(*pol.AuthZEN, authzen.WithCache(authzen.FileCache{Dir: filepath.Join(filepath.Dir(dir), "authzen-cache")}))
	if err != nil {
		a.errorf("note: the AuthZEN policy decision point was not asked: %v", err)
		return nil
	}
	ag := authzen.Agent{TagID: t.ID, Owner: t.Owner, OwnerKey: tag.ShortKeyID(t.KID), Name: t.Agent, Kind: t.Kind, Purpose: t.Purpose}
	f := authzen.Facts{Source: authzen.SourceRun, Verdict: hookVerified, Host: host}
	out := cl.Evaluate(context.Background(), ag.LaunchRequest(authzen.Program{Name: filepath.Base(program), Mode: mode}, f))
	if out.Allowed {
		return nil
	}
	why, _ := audit.Clean(out.Reason, audit.MaxSummary)
	var cause error
	if out.Err != nil {
		cause = fmt.Errorf("the AuthZEN policy decision point could not be asked and on_error is deny (%s)", why)
	} else {
		cause = fmt.Errorf("the AuthZEN policy decision point denied it: %s", why)
	}
	if !pol.ScopeEnforced() {
		a.errorf("note: %v (report mode: the agent starts)", cause)
		return nil
	}
	return cause
}
