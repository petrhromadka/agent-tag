package audit

import (
	"encoding/json"
	"strings"
)

// Dialect says where one agent's hook input keeps what the audit needs. Each
// list holds dotted member paths, tried in order. The agents' tool hook
// payloads are documented by their vendors (the citations are in
// internal/integrate/support.go, next to each agent's tool hook events); they
// were read on 2026-12-06 and are not tested against live agents.
type Dialect struct {
	Session []string
	Call    []string
	Tool    []string
	Args    []string
	Result  []string
	// ResultUnknown says that a result without a sign of failure is no
	// evidence that the call succeeded: the agent runs its after-tool hook
	// for a command that exits non-zero, and gives no exit status (Codex).
	ResultUnknown bool
	// Fix adjusts a Call for what the lists cannot express (an MCP tool
	// named by a field of its own, a tool name that carries the server).
	Fix func(o Options, in map[string]json.RawMessage, c *Call)
}

// generic is the dialect of an agent without an entry of its own, and the
// base of the others: the member names that most agents share (Claude Code,
// Codex, Droid, Qwen Code, Goose, Crush, Kiro, Kimi Code, Devin, Mistral
// Vibe, Copilot CLI in either spelling, and Cursor).
var generic = Dialect{
	Session: []string{"session_id", "sessionId", "sessionID", "conversation_id", "conversationId", "taskId", "trajectory_id"},
	Call:    []string{"tool_use_id", "toolUseId", "tool_call_id", "toolCallId", "call_id", "callId"},
	Tool:    []string{"tool_name", "toolName", "tool", "name"},
	Args:    []string{"tool_input", "toolInput", "toolArgs", "tool_args", "arguments", "args", "parameters", "input"},
	Result:  []string{"tool_response", "toolResponse", "tool_result", "toolResult", "tool_output", "result", "output"},
}

func with(base Dialect, f func(d *Dialect)) Dialect {
	f(&base)
	return base
}

var dialects = map[string]Dialect{
	// Claude Code: tool_name, tool_input (object), tool_response, tool_use_id,
	// session_id. PostToolUseFailure carries error ("Exit code N\n..."). An
	// MCP tool is mcp__<server>__<tool>, and mcp_server names its server.
	"claude-code": with(generic, func(d *Dialect) {
		d.Fix = func(o Options, in map[string]json.RawMessage, c *Call) {
			var s struct {
				Name string `json:"name"`
			}
			if v := lookup(in, "mcp_server"); v != nil && json.Unmarshal(v, &s) == nil && s.Name != "" {
				c.MCPServer = s.Name
				_, c.MCPTool = splitMCP(c.Tool)
			}
		}
	}),
	// Codex: the same member names; the Bash tool_response is a plain string
	// with no exit status.
	"codex": with(generic, func(d *Dialect) { d.ResultUnknown = true }),
	// Gemini CLI: BeforeTool and AfterTool; an MCP tool names its server in
	// mcp_context.
	"gemini-cli": with(generic, func(d *Dialect) {
		d.Fix = func(o Options, in map[string]json.RawMessage, c *Call) {
			var m struct {
				Server string `json:"server_name"`
				Tool   string `json:"tool_name"`
			}
			if v := lookup(in, "mcp_context"); v != nil && json.Unmarshal(v, &m) == nil && m.Server != "" {
				c.MCPServer, c.MCPTool = m.Server, m.Tool
			}
		}
	}),
	// Cursor: no session_id on tool hooks, a conversation_id instead; a tool_output that
	// is a JSON string; an MCP tool is "MCP:<tool>", and the MCP hooks name
	// the server in mcp_server_name.
	"cursor": with(generic, func(d *Dialect) {
		d.Session = []string{"conversation_id", "session_id", "sessionId"}
		d.Call = []string{"tool_use_id", "generation_id"}
		d.Fix = func(o Options, in map[string]json.RawMessage, c *Call) {
			if s := str(in, []string{"mcp_server_name"}); s != "" {
				c.MCPServer = s
				if c.MCPTool == "" {
					c.MCPTool = c.Tool
				}
			}
		}
	}),
	// Antigravity: camelCase, with the tool call in toolCall; PostToolUse
	// carries an error text and no result. Lazy MCP calls go through the
	// call_mcp_tool tool.
	"antigravity": {
		Session: []string{"conversationId"},
		Call:    []string{"toolCall.id"},
		Tool:    []string{"toolCall.name"},
		Args:    []string{"toolCall.args"},
		Fix: func(o Options, in map[string]json.RawMessage, c *Call) {
			if c.Tool != "call_mcp_tool" {
				return
			}
			args := objectOf(c.Args)
			c.MCPServer, c.MCPTool = strOf(args, []string{"ServerName"}), strOf(args, []string{"ToolName"})
		},
	},
	// Cline: a file hook with the tool call in tool_call and the result in
	// tool_result.
	"cline": {
		Session: []string{"taskId"},
		Call:    []string{"tool_call.id", "tool_result.id"},
		Tool:    []string{"tool_call.name", "tool_result.name"},
		Args:    []string{"tool_call.input", "tool_result.input"},
		Result:  []string{"tool_result"},
	},
	// Goose: tool_name is {extension}__{tool}; the built-in developer tools
	// have no prefix.
	"goose": with(generic, func(d *Dialect) {
		d.Session = []string{"session_id"}
		d.Call = []string{"tool_call_id"}
		d.Fix = func(o Options, in map[string]json.RawMessage, c *Call) {
			if s, t, ok := strings.Cut(c.Tool, "__"); ok && s != "" && t != "" {
				c.MCPServer, c.MCPTool = s, t
			}
		}
	}),
	// Droid: an MCP tool is <server>___<tool>, with three underscores.
	"droid": with(generic, func(d *Dialect) {
		d.Fix = func(o Options, in map[string]json.RawMessage, c *Call) {
			if s, t, ok := strings.Cut(c.Tool, "___"); ok && s != "" && t != "" {
				c.MCPServer, c.MCPTool = s, t
			}
		}
	}),
}

// aliases maps the catalog kinds whose dialect is another's. Every agent
// without an entry reads like generic.
var aliases = map[string]string{"cursor-agent": "cursor"}

func dialectFor(kind string) Dialect {
	if a, ok := aliases[kind]; ok {
		kind = a
	}
	if d, ok := dialects[kind]; ok {
		return d
	}
	return generic
}

// phases maps the names of tool events to a phase: the generic pre and post
// that a hand-written hook command can use, and the names the vendors give
// the events (lower case, so that preToolUse and PreToolUse are one).
var phases = map[string]string{
	"pre": Pre, "post": Post,
	"pretooluse": Pre, "posttooluse": Post, "posttoolusefailure": Post, // Claude Code and the agents that follow it, Copilot CLI, Cursor
	"pre_tool": Pre, "post_tool": Post, // Mistral Vibe
	"beforetool": Pre, "aftertool": Post, // Gemini CLI
	"execute.before": Pre, "execute.after": Post, // OpenCode 2.x
	"tool.call": Pre, "tool.result": Post, // Amp
}

// PhaseOf returns Pre or Post for the name of a tool event, ignoring case,
// and false for a name that is neither.
func PhaseOf(event string) (string, bool) {
	p, ok := phases[strings.ToLower(event)]
	return p, ok
}
