package siemfmt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"time"
)

// Column is one member of the flat record of an event: its name and its type
// in the words of an Azure Monitor data collection rule ("string", "long",
// "boolean", "datetime").
type Column struct {
	Name, Type string
}

// Columns lists the members of the flat record (Record) in a fixed order. The
// Splunk add-on's field aliases, the Microsoft Sentinel table AgentTag_CL and
// the detection rules that read it use these names; the first block is the
// columns of the verdict lookup (lookup.csv) under the same names, so a rule
// that reads the watchlist reads the table with the same projection.
var Columns = []Column{
	{"time", "datetime"},
	{"kind", "string"},
	{"event_id", "string"},
	{"seq", "long"},
	{"source", "string"},
	// The columns of the verdict lookup.
	{"device", "string"},
	{"pid", "long"},
	{"start", "datetime"},
	{"verdict", "string"},
	{"reason", "string"},
	{"tag_id", "string"},
	{"owner", "string"},
	{"agent", "string"},
	{"purpose", "string"},
	{"mine", "boolean"},
	// The agent and the process.
	{"agent_kind", "string"},
	{"launch_id", "string"},
	{"session_id", "string"},
	{"launch", "string"},
	{"account", "string"},
	{"process_name", "string"},
	{"image", "string"},
	{"sha256", "string"},
	{"signer", "string"},
	// What the event says.
	{"severity", "string"},
	{"severity_id", "long"},
	{"event_title", "string"},
	{"message", "string"},
	{"detail", "string"},
	{"frameworks", "string"},
	{"finding", "string"},
	{"mode", "string"},
	{"enforce_action", "string"},
	{"outcome", "string"},
	// An action record and an approval.
	{"phase", "string"},
	{"tool", "string"},
	{"tool_class", "string"},
	{"mcp_server", "string"},
	{"mcp_tool", "string"},
	{"summary", "string"},
	{"decision", "string"},
	{"status", "string"},
	{"call_id", "string"},
	{"scope", "string"},
	{"scope_by", "string"},
	{"scope_matcher", "string"},
	{"approval", "string"},
	{"approval_rule", "string"},
	{"approval_id", "string"},
	{"approved_by", "string"},
	// A gateway decision.
	{"gateway", "string"},
	{"gw_decision", "string"},
	{"http_status", "long"},
	{"method", "string"},
	{"path", "string"},
	{"route", "string"},
	{"upstream", "string"},
	{"remote", "string"},
	{"policy", "string"},
	{"policy_rule", "string"},
	{"deny_reason", "string"},
	{"deny_rule", "string"},
	{"quota", "string"},
	{"tokens_in", "long"},
	{"tokens_out", "long"},
	// Delegation receipts.
	{"receipt", "string"},
	{"chain", "string"},
	{"sub_agent", "string"},
}

// Record returns the event as a flat object with the members of Columns that
// the event has: text cleaned and cut as every encoder does, numbers and
// booleans as JSON numbers and booleans, times in RFC 3339 with
// milliseconds, UTC. Members without a value are left out. It is the body of
// a Splunk HEC event and a row of the Microsoft Sentinel table.
func (e *Event) Record() map[string]any {
	m := map[string]any{}
	str := func(k, v string, limit int) {
		if v = Clean(v, limit); v != "" {
			m[k] = v
		}
	}
	num := func(k string, n int64) {
		if n != 0 {
			m[k] = n
		}
	}
	if !e.Time.IsZero() {
		m["time"] = e.Time.UTC().Format(recordTime)
	}
	str("kind", string(e.Kind), MaxID)
	str("event_id", e.ID(), MaxID)
	num("seq", int64(e.Seq)) //nolint:gosec // a seq is far below 2^63
	str("source", e.Source, MaxID)
	str("device", e.Device, MaxName)
	num("pid", int64(e.PID))
	if t, err := time.Parse(time.RFC3339Nano, e.Start); err == nil {
		m["start"] = t.UTC().Format(recordTime)
	}
	str("verdict", e.Verdict, MaxID)
	str("reason", e.Reason, MaxText)
	str("tag_id", e.TagID, MaxID)
	str("owner", e.Owner, MaxName)
	str("agent", e.Agent, MaxName)
	str("purpose", e.Purpose, MaxText)
	if e.Verdict != "" {
		m["mine"] = e.Mine
	}
	str("agent_kind", e.AgentKind, MaxName)
	str("launch_id", e.LaunchID, MaxID)
	str("session_id", e.SessionID, MaxID)
	str("launch", e.Launch, MaxID)
	str("account", e.Account, MaxName)
	str("process_name", e.ProcessName, MaxName)
	str("image", e.Image, MaxName)
	str("sha256", e.SHA256, MaxID)
	str("signer", e.Signer, MaxName)
	sev := e.Severity()
	m["severity"] = SeverityName(sev)
	m["severity_id"] = int64(sev)
	str("event_title", e.Title(), MaxText)
	str("message", e.Message(), MaxText)
	str("detail", e.Detail, MaxText)
	if e.Frameworks != nil {
		str("frameworks", e.Frameworks.String(), MaxText)
	}
	str("finding", e.Finding, MaxID)
	str("mode", e.Mode, MaxID)
	str("enforce_action", e.EnforceAction, MaxID)
	str("outcome", e.Outcome, MaxID)
	str("phase", e.Phase, MaxID)
	str("tool", e.Tool, MaxName)
	str("tool_class", e.ToolClass, MaxID)
	str("mcp_server", e.MCPServer, MaxName)
	str("mcp_tool", e.MCPTool, MaxName)
	str("summary", e.Summary, MaxName)
	str("decision", e.Decision, MaxID)
	str("status", e.Status, MaxID)
	str("call_id", e.CallID, MaxID)
	str("scope", e.Scope, MaxID)
	str("scope_by", e.ScopeBy, MaxName)
	str("scope_matcher", e.ScopeMatcher, MaxID)
	str("approval", e.Approval, MaxID)
	str("approval_rule", e.ApprovalRule, MaxName)
	str("approval_id", e.ApprovalID, MaxID)
	str("approved_by", e.ApprovedBy, MaxID)
	str("gateway", e.Gateway, MaxName)
	str("gw_decision", e.GWDecision, MaxID)
	num("http_status", int64(e.HTTPStatus))
	str("method", e.Method, MaxID)
	str("path", e.Path, MaxName)
	str("route", e.Route, MaxName)
	str("upstream", e.Upstream, MaxName)
	str("remote", e.Remote, MaxName)
	str("policy", e.Policy, MaxID)
	str("policy_rule", e.PolicyRule, MaxName)
	str("deny_reason", e.DenyReason, MaxText)
	str("deny_rule", e.DenyRule, MaxName)
	str("quota", e.Quota, MaxID)
	num("tokens_in", e.TokensIn)
	num("tokens_out", e.TokensOut)
	str("receipt", e.Receipt, MaxID)
	str("chain", e.Chain, MaxID)
	str("sub_agent", e.SubAgent, MaxName)
	return m
}

// recordTime is the time layout of the flat record.
const recordTime = "2006-01-02T15:04:05.000Z07:00"

// SourceType is the name of the kind of an event as a Splunk sourcetype:
// "agent-tag:verdict", "agent-tag:action" and so on.
func (e *Event) SourceType() string { return "agent-tag:" + string(e.Kind) }

// Line returns one event as a single line in the format, without a line break:
// a CEF or LEEF line, or the OCSF object as compact JSON.
func Line(f Format, e *Event, opt Options) ([]byte, error) {
	switch f {
	case FormatCEF:
		return []byte(CEF(e, opt)), nil
	case FormatLEEF:
		return []byte(LEEF(e, opt)), nil
	case FormatOCSF:
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(OCSF(e, opt)); err != nil {
			return nil, err
		}
		return bytes.TrimRight(buf.Bytes(), "\n"), nil
	}
	return nil, fmt.Errorf("unknown event format %q", f)
}
