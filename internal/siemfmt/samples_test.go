package siemfmt_test

import (
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// The fixed world of the golden tests: one event of every kind, written the way
// the readers of the logs build them. Times are fixed, so the output is.
const (
	sampleTag     = "agt2_9f8e7d6c_1a2b3c4d5e6f"
	sampleLaunch  = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	sampleSession = "sess-7f3a"
	sampleDevice  = "build-1.example.com"
	sampleStart   = "2026-12-01T10:03:00.123456789Z"
	sampleSHA     = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
)

var sampleTime = time.Date(2026, 12, 6, 12, 0, 0, 123_000_000, time.UTC)

type sample struct {
	name string
	ev   siemfmt.Event
}

func refs(r framework.Refs) *framework.Refs {
	if r.IsZero() {
		return nil
	}
	return &r
}

// agentRow is the part of a verdict that comes from a process row.
func agentRow() siemfmt.Event {
	return siemfmt.Event{
		Source: "reconcile", Time: sampleTime, Device: sampleDevice, PID: 4242, Start: sampleStart,
		ProcessName: "claude", Image: "/usr/local/bin/claude", SHA256: sampleSHA, Account: "builder",
		TagID: sampleTag, LaunchID: sampleLaunch, Agent: "build-bot", AgentKind: "claude-code",
		Owner: "Petr", Purpose: "nightly build", Launch: "run",
		Key: sampleDevice + "|4242|" + sampleStart,
	}
}

// callRecord is the part of an action record that every tool call has.
func callRecord() siemfmt.Event {
	return siemfmt.Event{
		Source: "actionlog", Time: sampleTime, Seq: 41, Device: sampleDevice, AgentKind: "claude-code",
		TagID: sampleTag, LaunchID: sampleLaunch, SessionID: sampleSession, Phase: "pre", Decision: "allow",
		CallID: "toolu_01", Key: "actions|41",
	}
}

func samples() []sample {
	d := framework.Default()
	var out []sample
	add := func(name string, e siemfmt.Event, kind siemfmt.Kind) {
		e.Kind = kind
		out = append(out, sample{name, e})
	}

	e := agentRow()
	e.Verdict, e.Reason = "claim-invalid", "bad-signature"
	e.Detail = "the tag's signature does not verify with any trusted key"
	e.Frameworks = refs(d.Verdict("claim-invalid", "bad-signature"))
	add("verdict-claim-invalid", e, siemfmt.KindVerdict)

	e = agentRow()
	e.Verdict, e.Mine = "verified", true
	e.Receipt, e.Chain, e.ChainDepth, e.SubAgent = "rcp_5e6f7a8b", "ab12cd34ef56", 2, "reviewer"
	add("verdict-verified", e, siemfmt.KindVerdict)

	e = agentRow()
	e.TagID, e.LaunchID, e.Owner, e.Purpose, e.Launch, e.AgentKind = "", "", "", "", "", ""
	e.Agent = "Claude Code"
	e.Verdict = "untagged"
	e.Detail = "a known agent runs with no launcher among its ancestors"
	e.Frameworks = refs(d.Verdict("untagged", ""))
	add("verdict-untagged", e, siemfmt.KindVerdict)

	e = agentRow()
	e.Verdict, e.Mine = "verified", true
	e.Finding, e.Mode, e.Flags = "unsafe-mode", "bypass", []string{"--dangerously-skip-permissions"}
	e.Detail = "claude was started in bypass mode (--dangerously-skip-permissions); the tag allows it"
	e.Allowed = true
	e.Frameworks = refs(d.Finding("unsafe-mode"))
	add("finding-unsafe-mode", e, siemfmt.KindFinding)

	e = agentRow()
	e.TagID, e.LaunchID, e.Owner, e.Purpose, e.Launch, e.AgentKind, e.Agent = "", "", "", "", "", "", "Claude Code"
	e.Verdict = "untagged"
	e.Finding = "lifecycle-ancestor"
	e.Detail = "claude was started below npm install (pid 900), which runs the install scripts of packages -> sh"
	e.Frameworks = refs(d.Finding("lifecycle-ancestor"))
	add("finding-lifecycle-ancestor", e, siemfmt.KindFinding)

	add("finding-unknown-launch", siemfmt.Event{
		Source: "reconcile", Time: sampleTime, Device: sampleDevice, LaunchID: sampleLaunch, TagID: sampleTag,
		Finding: "unknown-launch", Detail: "the gateway saw launch " + sampleLaunch + " that no launch record or telemetry knows",
		Frameworks: refs(d.Finding("unknown-launch")), Key: "gateway|unknown-launch",
	}, siemfmt.KindFinding)

	add("finding-unaudited-session", siemfmt.Event{
		Source: "reconcile", Time: sampleTime, Device: sampleDevice, LaunchID: sampleLaunch, TagID: sampleTag,
		Finding: "unaudited-session", Detail: "a verified agent ran and neither an action log nor an OpenTelemetry export names its launch",
		Frameworks: refs(d.Finding("unaudited-session")), Key: "actions|unaudited-session",
	}, siemfmt.KindFinding)

	add("finding-inventoried-untagged", siemfmt.Event{
		Source: "reconcile", Time: sampleTime, Device: sampleDevice, Agent: "Claude Code", Account: "builder",
		Finding: "inventoried-untagged", Reason: "no-process",
		Detail:     "the EDR inventory lists Claude Code for builder on build-1.example.com and no valid tag stands behind it",
		Frameworks: refs(framework.Union(d.Finding("inventoried-untagged"), d.Reason("no-process"))), Key: "inventory|inventoried-untagged",
	}, siemfmt.KindFinding)

	e = agentRow()
	e.Verdict, e.Reason = "verified", "revoked"
	e.Detail = "the tag was revoked at 2026-12-06T11:58:00Z, while the agent runs"
	e.EnforceAction, e.Outcome, e.PIDs = "stop", "terminated", []int{4242, 4243, 4290}
	e.Frameworks = refs(d.Reason("revoked"))
	add("enforcement-stop", e, siemfmt.KindEnforcement)

	e = agentRow()
	e.Verdict, e.Reason = "claim-invalid", "expired"
	e.Detail = "the tag expired"
	e.EnforceAction, e.Outcome, e.PIDs = "report", "reported", []int{4242}
	add("enforcement-report", e, siemfmt.KindEnforcement)

	e = callRecord()
	e.Tool, e.ToolClass, e.Summary, e.ArgsSHA256 = "Bash", "shell", "npm", strings.Repeat("ab", 32)
	add("action-shell", e, siemfmt.KindAction)

	e = callRecord()
	e.Phase, e.Tool, e.ToolClass, e.Summary, e.Status = "post", "Bash", "shell", "npm", "error"
	code := 1
	e.ExitCode = &code
	add("action-shell-failed", e, siemfmt.KindAction)

	e = callRecord()
	e.Tool, e.ToolClass, e.Summary = "Read", "file", "/home/builder/project/README.md"
	add("action-file-read", e, siemfmt.KindAction)

	e = callRecord()
	e.Tool, e.ToolClass, e.Summary = "Edit", "file", "/home/builder/project/main.go"
	add("action-file-edit", e, siemfmt.KindAction)

	e = callRecord()
	e.Tool, e.ToolClass, e.MCPServer, e.MCPTool, e.Summary = "mcp__github__create_issue", "mcp", "github", "create_issue", "github/create_issue"
	add("action-mcp", e, siemfmt.KindAction)

	e = callRecord()
	e.Tool, e.ToolClass, e.Summary = "WebFetch", "web", "example.com"
	add("action-web", e, siemfmt.KindAction)

	e = callRecord()
	e.Tool, e.ToolClass, e.Summary, e.Decision = "Bash", "shell", "rm", "deny"
	e.Approval, e.ApprovalRule, e.ApprovalRequest = "required", "deny-rm", "apr_0123456789abcdef"
	add("action-denied", e, siemfmt.KindAction)

	e = callRecord()
	e.Tool, e.ToolClass, e.Summary, e.Decision = "Read", "file", "/home/builder/secrets/token.txt", "denied:scope"
	e.Scope, e.ScopeBy, e.ScopeMatcher, e.ScopeDetail = "denied", "tag", "paths.deny", "/home/builder/secrets/token.txt"
	add("action-denied-scope", e, siemfmt.KindAction)

	e = callRecord()
	e.Tool, e.ToolClass, e.Summary, e.Source = "prompt", "prompt", "", "actionlog"
	add("action-prompt", e, siemfmt.KindAction)

	e = callRecord()
	e.Source = "approvals"
	e.Tool, e.ToolClass, e.Detail = "Bash", "shell", "rm -rf build"
	e.Approval, e.ApprovalRule, e.ApprovalRequest, e.Surface, e.Count = "pending", "deny-rm", "apr_0123456789abcdef", "hook", 3
	e.Decision, e.Phase, e.CallID, e.SessionID = "", "", "", ""
	add("approval-pending", e, siemfmt.KindApproval)

	e = callRecord()
	e.Source = "approvals"
	e.Tool, e.ToolClass, e.Detail = "Bash", "shell", "rm -rf build"
	e.Approval, e.ApprovalRule, e.ApprovalRequest, e.Surface, e.Count = "approved", "deny-rm", "apr_0123456789abcdef", "hook", 3
	e.ApprovalID, e.ApprovedBy = "apv_aa11bb22", "3fa9c0de"
	e.Decision, e.Phase, e.CallID, e.SessionID = "", "", "", ""
	add("approval-approved", e, siemfmt.KindApproval)

	gw := siemfmt.Event{
		Source: "gatewaylog", Time: sampleTime, Seq: 7, Gateway: "http://127.0.0.1:8787", GWMode: "require",
		GWDecision: "forwarded", HTTPStatus: 200, Method: "POST", Path: "/v1/messages", Route: "anthropic",
		Upstream: "https://api.anthropic.com", Remote: "127.0.0.1:50714", Verdict: "verified",
		TagID: sampleTag, LaunchID: sampleLaunch, SessionID: sampleSession, Owner: "Petr", Agent: "build-bot", AgentKind: "claude-code",
		Device: sampleDevice, Policy: "allow", TokensIn: 1200, TokensOut: 340, ReqBytes: 5120, RespBytes: 20480, DurationMS: 812,
		Receipt: "rcp_5e6f7a8b", Chain: "ab12cd34ef56", ChainDepth: 2, SubAgent: "reviewer", Receipts: []string{"rcp_1c2d3e4f", "rcp_5e6f7a8b"},
		Key: "gateway|7",
	}
	add("gateway-forwarded", gw, siemfmt.KindGateway)

	gw.GWDecision, gw.HTTPStatus, gw.Policy, gw.PolicyRule = "rejected", 403, "deny", "no-opus"
	gw.DenyReason, gw.DenyRule, gw.Seq, gw.Key = "model not allowed", "no-opus", 8, "gateway|8"
	gw.Receipt, gw.Chain, gw.ChainDepth, gw.SubAgent, gw.Receipts = "", "", 0, "", nil
	add("gateway-rejected", gw, siemfmt.KindGateway)

	return out
}
