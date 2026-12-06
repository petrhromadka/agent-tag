package otel

import (
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// timeLayout is the time format of the action log: UTC with nine digits, as
// 'agent-tag hook' writes it, so that the lines sort by time.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

// Products whose OpenTelemetry events are mapped. The names are the catalog
// kinds, as the action log's kind member has them.
const (
	ProductClaudeCode = "claude-code"
	ProductCodex      = "codex"
)

// Origin says who a log record is from, as far as the record and its
// resource say. Every member is a claim of the agent's own export: the
// reconciler joins it to a launch it can verify.
type Origin struct {
	// Product is the agent product that wrote the event (claude-code,
	// codex).
	Product string
	// LaunchID is agent_tag.launch_id, which 'run' and 'wrap' put into the
	// agent's OTEL_RESOURCE_ATTRIBUTES; empty for an attached agent.
	LaunchID string
	// TagID is agent_tag.id, or gen_ai.agent.id when that is a tag id.
	TagID string
	// SessionID is the agent's own session id: session.id for Claude Code,
	// conversation.id for Codex.
	SessionID string
	// Host is host.name.
	Host string
}

// Event is one log record of a product this package knows. Rec is nil for a
// record that is not a tool decision, a tool result or a prompt (an API
// request, a metric-like event): the record still shows that the agent's
// stream reached the file.
type Event struct {
	Origin Origin
	At     time.Time
	Rec    *audit.Record
}

// Stats counts what a read saw.
type Stats struct {
	// Lines is the lines read; Records the log records in them.
	Lines, Records int
	// Mapped counts the records that made an action record; Known the
	// records of the products that did not (no tool event); Other the
	// records of any other source.
	Mapped, Known, Other int
	// NoTime counts tool events that were skipped because they had no
	// time.
	NoTime int
}

// Read reads an OTLP JSON logs file and calls emit for every log record of
// Claude Code or Codex. A line that is not an export request is reported to
// bad and skipped; an error is returned only when the input cannot be read.
func Read(rd io.Reader, bad func(line int, err error), emit func(Event)) (Stats, error) {
	var st Stats
	err := telemetry.EachLine(rd, func(n int, line []byte) error {
		st.Lines++
		if err := Decode(line, func(res Resource, rec LogRecord) {
			st.Records++
			ev, ok := Map(res, rec)
			switch {
			case !ok:
				st.Other++
			case ev.Rec == nil:
				st.Known++
				emit(ev)
			case ev.At.IsZero():
				st.NoTime++
			default:
				st.Mapped++
				emit(ev)
			}
		}); err != nil && bad != nil {
			bad(n, err)
		}
		return nil
	})
	return st, err
}

// eventOf names the product and the event of a log record. Claude Code
// writes the event as a log record whose body is "claude_code.<event>" and
// whose event.name attribute is "<event>"; Codex writes event.name as
// "codex.<event>"; newer SDKs set the record's eventName member. The first
// of these that carries a product prefix decides.
func eventOf(rec LogRecord) (product, name string) {
	for _, c := range []string{rec.EventName, rec.Attrs["event.name"], rec.Body} {
		switch {
		case strings.HasPrefix(c, "claude_code."):
			return ProductClaudeCode, strings.TrimPrefix(c, "claude_code.")
		case strings.HasPrefix(c, "codex."):
			return ProductCodex, strings.TrimPrefix(c, "codex.")
		}
	}
	return "", ""
}

// first returns the first non-empty attribute of the record, then of the
// resource.
func first(res Resource, rec LogRecord, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(rec.Attrs[k]); v != "" {
			return v
		}
	}
	for _, k := range keys {
		if v := strings.TrimSpace(res.Attrs[k]); v != "" {
			return v
		}
	}
	return ""
}

// originOf reads the join keys of a record. Attributes of the record win over
// the resource's: an agent that copies its resource attributes onto every
// event (Claude Code does) gives the same values in both places.
func originOf(res Resource, rec LogRecord, product string) Origin {
	o := Origin{Product: product, Host: first(res, rec, "host.name")}
	if id := first(res, rec, "agent_tag.launch_id"); audit.ValidLaunchID(id) {
		o.LaunchID = id
	}
	for _, k := range []string{"agent_tag.id", "gen_ai.agent.id"} {
		if id := first(res, rec, k); audit.ValidTagID(id) {
			o.TagID = id
			break
		}
	}
	keys := []string{"session.id", "gen_ai.conversation.id"}
	if product == ProductCodex {
		keys = []string{"conversation.id", "session.id", "gen_ai.conversation.id"}
	}
	o.SessionID, _ = audit.Clean(first(res, rec, keys...), audit.MaxID)
	o.Host, _ = audit.Clean(o.Host, 256)
	return o
}

// Map maps one log record to an event. ok is false for a record of another
// source. A record of a known product that is not a tool event gives an event
// with no Rec.
func Map(res Resource, rec LogRecord) (Event, bool) {
	product, name := eventOf(rec)
	if product == "" {
		return Event{}, false
	}
	ev := Event{Origin: originOf(res, rec, product), At: rec.Time}
	var phase string
	switch name {
	case "tool_decision":
		phase = audit.Pre
	case "tool_result":
		phase = audit.Post
	case "user_prompt":
		phase = audit.Pre
	default:
		return ev, true
	}
	if ev.At.IsZero() {
		ev.At = parseStamp(rec.Attrs["event.timestamp"])
	}
	r := record(res, rec, ev.Origin, name, phase)
	r.Time = ev.At.UTC().Format(timeLayout)
	r.Source = audit.SourceOTel
	r.Event, _ = audit.Clean(eventName(rec), audit.MaxTool)
	ev.Rec = &r
	return ev, true
}

func eventName(rec LogRecord) string {
	product, name := eventOf(rec)
	switch product {
	case ProductClaudeCode:
		return "claude_code." + name
	case ProductCodex:
		return "codex." + name
	}
	return ""
}

func parseStamp(s string) time.Time {
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(s))
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// record builds the action record of a tool decision, a tool result or a
// prompt. It copies names, ids and counts, and a summary derived the way the
// hook derives it, from the tool details the agent exported when its operator
// switched them on. It never copies arguments, prompt text, tool output or
// error messages, and it computes no argument digest: what an agent exports
// of its arguments is cut, so a digest of it would not match the hook's.
func record(res Resource, rec LogRecord, o Origin, name, phase string) audit.Record {
	opt := audit.Options{Kind: o.Product, Phase: phase}
	if name == "user_prompt" {
		r := audit.Call{Tool: "user_prompt", Class: audit.ClassPrompt, SessionID: o.SessionID}.Record(opt)
		if n, err := strconv.Atoi(rec.Attrs["prompt_length"]); err == nil && n >= 0 {
			r.Summary = strconv.Itoa(n) + " characters"
		}
		return finish(r, o, phase)
	}
	c := audit.Call{Tool: rec.Attrs["tool_name"], SessionID: o.SessionID, CallID: firstOf(rec.Attrs, "tool_use_id", "call_id")}
	var size string
	switch o.Product {
	case ProductClaudeCode:
		c.Args = claudeArgs(rec, &c)
		size = rec.Attrs["tool_input_size_bytes"]
	case ProductCodex:
		c.Args = codexArgs(rec)
		if rec.Attrs["arguments"] != "" {
			size = strconv.Itoa(len(rec.Attrs["arguments"]))
		}
		if s := rec.Attrs["mcp_server"]; s != "" && c.MCPServer == "" {
			c.MCPServer, c.MCPTool = s, c.Tool
		}
	}
	if c.Tool == "" {
		c.Tool = "unknown"
	}
	named := c.MCPServer != ""
	c.Classify()
	// Claude Code names every MCP tool "mcp_tool" and hides the server unless
	// the tool details are on: that is a placeholder, not a server called
	// "tool".
	if o.Product == ProductClaudeCode && c.Tool == "mcp_tool" && !named {
		c.MCPServer, c.MCPTool, c.Summary = "", "", ""
		c.Class = audit.ClassMCP
	}
	if rec.Attrs["tool_source"] == "mcp" && c.Class != audit.ClassMCP {
		c.Class, c.Summary = audit.ClassMCP, ""
	}
	c.Args = nil
	if phase == audit.Post {
		switch rec.Attrs["success"] {
		case "true":
			c.Status = audit.StatusOK
		case "false":
			c.Status = audit.StatusError
		default:
			c.Status = audit.StatusUnknown
		}
	}
	r := c.Record(opt)
	if n, err := strconv.Atoi(size); err == nil && n > 0 {
		r.ArgsBytes = n
	}
	r.Decision = decision(o.Product, rec.Attrs)
	if phase == audit.Post {
		r.Decision = audit.Allow // the tool ran, so it was allowed
	}
	return finish(r, o, phase)
}

func firstOf(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(m[k]); v != "" {
			return v
		}
	}
	return ""
}

func finish(r audit.Record, o Origin, phase string) audit.Record {
	r.V = audit.Version
	r.Phase, r.Kind = phase, o.Product
	r.Host, r.TagID, r.LaunchID, r.SessionID = o.Host, o.TagID, o.LaunchID, o.SessionID
	if r.Decision == "" {
		r.Decision = audit.Allow
	}
	r.Truncated = nil
	return r
}

// decision reads the permission decision of a tool_decision event. A word
// that is not known is "ask": the record does not claim the call was allowed.
func decision(product string, attrs map[string]string) string {
	d := strings.ToLower(strings.TrimSpace(attrs["decision"]))
	if d == "" {
		return audit.Allow
	}
	switch product {
	case ProductClaudeCode:
		switch d {
		case "accept":
			return audit.Allow
		case "reject":
			return audit.Deny
		}
	case ProductCodex:
		switch {
		case strings.HasPrefix(d, "approved"):
			return audit.Allow
		case strings.HasPrefix(d, "denied"), d == "timed_out", d == "abort":
			return audit.Deny
		}
	}
	return audit.Ask
}

// claudeArgs builds the arguments object the hook classifier reads from what
// Claude Code exports when OTEL_LOG_TOOL_DETAILS=1: tool_input (the
// serialized arguments, each value cut at 512 characters) or tool_parameters
// (for the Bash tool full_command, for MCP tools the server and tool names).
// Without the details there is nothing, and the record has no summary.
func claudeArgs(rec LogRecord, c *audit.Call) json.RawMessage {
	if p := rec.Attrs["tool_parameters"]; p != "" {
		var params map[string]json.RawMessage
		if json.Unmarshal([]byte(p), &params) == nil {
			c.MCPServer, _ = audit.Clean(jsonString(params["mcp_server_name"]), audit.MaxTool)
			c.MCPTool, _ = audit.Clean(jsonString(params["mcp_tool_name"]), audit.MaxTool)
			if cmd := jsonString(params["full_command"]); cmd != "" {
				b, _ := json.Marshal(map[string]string{"command": cmd})
				return b
			}
		}
	}
	if in := rec.Attrs["tool_input"]; in != "" && json.Valid([]byte(in)) {
		return json.RawMessage(in)
	}
	return nil
}

// codexArgs reads Codex's arguments log attribute, which holds the call's
// arguments as JSON. A command that is an argument vector is reduced to the
// words a shell would run, so the classifier finds the program.
func codexArgs(rec LogRecord) json.RawMessage {
	in := rec.Attrs["arguments"]
	if in == "" || !json.Valid([]byte(in)) {
		return nil
	}
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(in), &m) != nil {
		return nil
	}
	var argv []string
	if raw, ok := m["command"]; ok && json.Unmarshal(raw, &argv) == nil && len(argv) > 0 {
		cmd := strings.Join(argv, " ")
		if len(argv) >= 3 && (argv[1] == "-lc" || argv[1] == "-c") {
			cmd = argv[2]
		}
		b, _ := json.Marshal(cmd)
		m["command"] = b
		out, _ := json.Marshal(m)
		return out
	}
	return json.RawMessage(in)
}

func jsonString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}
