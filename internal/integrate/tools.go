package integrate

import (
	"errors"
	"fmt"
	"strings"
)

// toolHookTimeout is the timeout given to a tool hook, in seconds: a tool
// hook runs before and after every tool call, so it is held to a much shorter
// time than the attach hook (the command itself takes milliseconds).
const toolHookTimeout = 10

// unverifiedTools closes the paragraph that says what the tool hooks see.
const unverifiedTools = "The tool-hook events and their input follow the vendors' documentation as read on 2026-12-06; they have not been tested against a live installation."

// ToolHooks says how an agent's own tool-call hooks run 'agent-tag hook', which
// writes the action log. An agent without tool-call hooks has none of these
// and says why in Note.
type ToolHooks struct {
	// Pre is the before-tool event ("PreToolUse", "BeforeTool", "pre_tool").
	Pre string
	// Post are the after-tool events: one for the tool that ran, and for
	// some agents another for the tool that failed.
	Post []string
	// Source is the vendor documentation page of the events and their input.
	Source string
	// Note is what limits the audit for this agent (what the hook cannot
	// see), or, for an agent without tool-call hooks, why there are none.
	Note string
}

// Supported reports whether the agent has tool-call hooks that
// 'agent-tag integrate --audit' can use.
func (t ToolHooks) Supported() bool { return t.Pre != "" }

// Events returns the events of the tool hooks, the before-tool event first.
func (t ToolHooks) Events() []string {
	if !t.Supported() {
		return nil
	}
	return append([]string{t.Pre}, t.Post...)
}

// toolArgs are the arguments of the tool hook command, after the binary.
func (o Options) toolArgs(kind, event string) []string {
	args := []string{"hook", event, "--agent", kind, "--tag", o.TagID}
	if o.RecordArgs {
		args = append(args, "--record-args")
	}
	return args
}

// toolCommand returns the tool hook command line for a hook that a shell
// runs.
func (o Options) toolCommand(shell, kind, event string) string {
	rest := " " + strings.Join(o.toolArgs(kind, event), " ")
	switch shell {
	case shPS:
		return "& " + psQuote(o.Bin) + rest
	case shCmd:
		return `"` + o.Bin + `"` + rest
	}
	return posixQuote(o.Bin) + rest
}

// tools returns the tool hooks of the agent named by its integrate name.
func tools(agent string) ToolHooks {
	s, _ := SupportFor(agent)
	return s.Tools
}

// auditEvents returns the events that get a tool hook for the agent, or nil
// when o does not ask for an audit.
func (o Options) auditEvents() []string {
	if !o.Audit {
		return nil
	}
	return tools(o.Agent).Events()
}

// addToolHooks adds a tool hook to the events of a hook file in the shape that
// Claude Code, Codex, Gemini CLI and Droid share: one hook per tool event,
// built by mk.
func (o Options) addToolHooks(ev hookEvents, mk func(event string) hook) {
	for _, e := range o.auditEvents() {
		ev[e] = append(ev[e], hookGroup{Hooks: []hook{mk(e)}})
	}
}

// validateAudit checks the audit options.
func (o Options) validateAudit() error {
	if o.RecordArgs && !o.Audit {
		return errors.New("--record-args needs --audit")
	}
	if !o.Audit {
		return nil
	}
	if t := tools(o.Agent); !t.Supported() {
		return fmt.Errorf("%s has no tool-call hooks to audit: %s", o.Agent, t.Note)
	}
	return nil
}

// auditNotes are the notes of a plan with tool hooks: what the hook records,
// where, and what it cannot see.
func (o Options) auditNotes() []string {
	if !o.Audit {
		return nil
	}
	t := tools(o.Agent)
	n := []string{
		"Tool hooks (--audit): '" + o.Bin + " hook' runs on " + strings.Join(t.Events(), ", ") + " and appends one record per tool call to the action log, actions.jsonl next to the launch log (docs/audit.md). It observes only, unless a require_approval rule of a hook policy is in enforce mode (docs/approvals.md): then it refuses a gated call with exit status 2 and a message on stderr, which the agents that document that status for their before-tool hook treat as a block. It writes nothing to stdout and otherwise exits 0. Vendor documentation: " + t.Source + ". " + unverifiedTools,
	}
	if o.RecordArgs {
		n = append(n, "--record-args puts the arguments of every tool call in clear into the action log: commands, file contents and URLs can hold secrets. Without it a record holds only a SHA-256 digest of the arguments and a short summary.")
	} else {
		n = append(n, "The action log holds a SHA-256 digest of each tool call's arguments and a short summary (the command's first word, the file path, the web host, the MCP server and tool), not the arguments. Add --record-args to record them in clear.")
	}
	if t.Note != "" {
		n = append(n, "Limit: "+t.Note)
	}
	return n
}
