// Package integrate generates the configuration that makes an agent product
// run 'agent-tag attach' from its own hooks (or 'agent-tag wrap' as its
// process wrapper), and states honestly which parts the agent can enforce.
//
// Generation is pure and deterministic: the same Options always give the same
// bytes. The package does no I/O. What it generates follows each vendor's
// documentation as read on 2026-12-04; none of it has been tested against a
// live installation of the product.
package integrate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/otelenv"
)

// Agent names accepted in Options.Agent.
const (
	ClaudeCode = "claude-code"
	Codex      = "codex"
	GeminiCLI  = "gemini-cli"
	CopilotCLI = "copilot-cli"
	Cursor     = "cursor"
	OpenCode   = "opencode"

	// Added with the catalog of version 23.
	Goose       = "goose"
	Crush       = "crush"
	Kiro        = "kiro"
	QwenCode    = "qwen-code"
	Cline       = "cline"
	Amp         = "amp"
	Droid       = "droid"
	KimiCLI     = "kimi-cli"
	MistralVibe = "mistral-vibe"
	Antigravity = "antigravity"
	Windsurf    = "windsurf"
)

// hookTimeout is the timeout given to every hook, in seconds (Gemini CLI
// takes milliseconds and gets the same duration).
const hookTimeout = 30

// unverified closes every enforcement paragraph.
const unverified = "This follows the vendor's documentation as read on 2026-12-04; it has not been tested against a live installation."

// Options select what Generate produces.
type Options struct {
	Agent      string // claude-code, codex, gemini-cli, copilot-cli, cursor, opencode
	TagID      string // agt2_... (or agt_ for format 1)
	KID        string // the tag key fingerprint, may be "" (then omit agent_tag.kid)
	AgentName  string // the tag's agent name for gen_ai.agent.name, may be ""
	Bin        string // absolute path of agent-tag on the target machines
	OS         string // linux, darwin or windows
	Managed    bool   // machine-wide, administrator-owned configuration
	FailClosed bool
	Header     string // "X-Agent-Tag: <token>" only when the user opted in with --header (Claude Code only); "" otherwise
	// Audit adds the agent's tool-call hooks, which run 'agent-tag hook' to
	// record every tool call in the action log; RecordArgs makes them record
	// the arguments in clear (Audit only).
	Audit      bool
	RecordArgs bool
	// ForbidBypass (Managed only) adds the vendor's switch that keeps the
	// permission bypass modes of the catalog from being used: Claude Code's
	// permissions.disableBypassPermissionsMode, Codex's allowed_sandbox_modes
	// without danger-full-access. 'agent-tag managed generate' sets it.
	ForbidBypass bool
}

// File is one generated file.
type File struct {
	Name    string // file name used with --out (no directories)
	Dest    string // where it goes on the target machine
	Content []byte
	Exec    bool   // the file must be executable
	Note    string // how to install or merge it
}

// Plan is the generated configuration and what it can and cannot enforce.
type Plan struct {
	Agent       string // display name
	Enforced    bool   // true only when Managed and the agent can enforce the hook per its vendor docs
	Enforcement string // what is enforced and what is not
	Files       []File
	Notes       []string // other caveats
}

// Agents returns the supported agent names in a fixed order.
func Agents() []string {
	return []string{ClaudeCode, Codex, GeminiCLI, CopilotCLI, Cursor, OpenCode,
		Goose, Crush, Kiro, QwenCode, Cline, Amp, Droid, KimiCLI, MistralVibe, Antigravity, Windsurf}
}

var tagIDRe = regexp.MustCompile(`^agt2?_[0-9a-f]+_[0-9a-f]+$`)

// Generate builds the plan for o.
func Generate(o Options) (*Plan, error) {
	if err := o.validate(); err != nil {
		return nil, err
	}
	switch o.Agent {
	case ClaudeCode:
		return claudePlan(o)
	case Codex:
		return codexPlan(o)
	case GeminiCLI:
		return geminiPlan(o)
	case CopilotCLI:
		return copilotPlan(o)
	case Cursor:
		return cursorPlan(o)
	case OpenCode:
		return opencodePlan(o)
	case Goose:
		return goosePlan(o)
	case Crush:
		return crushPlan(o)
	case Kiro:
		return kiroPlan(o)
	case QwenCode:
		return qwenPlan(o)
	case Cline:
		return clinePlan(o)
	case Amp:
		return ampPlan(o)
	case Droid:
		return droidPlan(o)
	case KimiCLI:
		return kimiPlan(o)
	case MistralVibe:
		return vibePlan(o)
	case Antigravity:
		return antigravityPlan(o)
	default:
		return windsurfPlan(o)
	}
}

func (o Options) validate() error {
	if o.ForbidBypass && !o.Managed {
		return errors.New("forbidding the bypass modes needs managed settings: a user file cannot hold users back")
	}
	known := false
	for _, a := range Agents() {
		known = known || a == o.Agent
	}
	if !known {
		return fmt.Errorf("unknown agent %q (one of %s)", o.Agent, strings.Join(Agents(), ", "))
	}
	switch o.OS {
	case "linux", "darwin", "windows":
	default:
		return fmt.Errorf("unknown --os %q (linux, darwin or windows)", o.OS)
	}
	if !tagIDRe.MatchString(o.TagID) {
		return fmt.Errorf("%q is not a tag id", o.TagID)
	}
	if err := o.validateBin(); err != nil {
		return err
	}
	if o.Header != "" {
		if o.Agent != ClaudeCode {
			return errors.New("--header is only available for claude-code (the other agents have no setting that sends a custom header)")
		}
		if strings.ContainsAny(o.Header, "\r\n\x00") {
			return errors.New("the header must be a single line")
		}
	}
	if o.FailClosed && !canFailClosed(o.Agent) {
		return fmt.Errorf("fail-closed is not available for %s: %s", o.Agent, noBlock(o.Agent))
	}
	return o.validateAudit()
}

// canFailClosed reports whether --fail-closed does anything for the agent:
// Claude Code and Codex block the prompt, Kiro blocks the prompt (3.7 or
// later), and Windsurf (Devin) refuses the session itself.
func canFailClosed(agent string) bool {
	switch agent {
	case ClaudeCode, Codex, Kiro, Windsurf:
		return true
	}
	return false
}

// noBlock says why an agent's session-start hook cannot gate the session.
func noBlock(agent string) string {
	switch agent {
	case GeminiCLI:
		return "its SessionStart hook is advisory and never blocks"
	case CopilotCLI:
		return "its sessionStart hook cannot block and its hook timeouts are fail-open"
	case Cursor:
		return "its sessionStart hook is fire-and-forget and never blocks"
	case OpenCode, Amp:
		return "its plugin cannot block the session"
	case Goose, Crush:
		return "its SessionStart hook is observe-only and every hook failure is fail-open"
	case Cline:
		return "its TaskStart hook runs detached in the CLI and never blocks"
	case Droid:
		return "exit status 2 on SessionStart is a non-blocking error"
	case KimiCLI:
		return "its SessionStart hook is observation-only"
	case MistralVibe:
		return "its session_start hook only adds context and cannot block"
	case Antigravity:
		return "its SessionStart hook cannot block and hook errors are ignored"
	}
	return "its SessionStart hook cannot block the session"
}

func (o Options) validateBin() error {
	if o.Bin == "" {
		return errors.New("the agent-tag path is empty")
	}
	for _, r := range o.Bin {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("the agent-tag path %q holds a control character", o.Bin)
		}
	}
	if o.OS == "windows" {
		if !winAbs(o.Bin) {
			return fmt.Errorf("the agent-tag path %q is not an absolute Windows path", o.Bin)
		}
		if strings.ContainsAny(o.Bin, "\"%‘’‚‛") {
			return fmt.Errorf("the agent-tag path %q holds a quote or percent character that cannot be quoted safely for cmd.exe or PowerShell", o.Bin)
		}
		return nil
	}
	if !strings.HasPrefix(o.Bin, "/") {
		return fmt.Errorf("the agent-tag path %q is not absolute", o.Bin)
	}
	return nil
}

func winAbs(p string) bool {
	if strings.HasPrefix(p, `\\`) {
		return true
	}
	return len(p) > 3 && p[1] == ':' && p[2] == '\\' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z')
}

// shell kinds a hook command line is written for.
const (
	shPOSIX = "posix"
	shPS    = "powershell"
	shCmd   = "cmd"
)

func posixQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
func psQuote(s string) string    { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

// attachArgs are the arguments of the attach command, after the binary.
func (o Options) attachArgs(kind string) []string {
	args := []string{"attach", "--agent", kind, "--tag", o.TagID}
	if o.FailClosed {
		args = append(args, "--fail-closed")
	}
	return args
}

// command returns the attach command line for a hook that a shell runs.
func (o Options) command(shell, kind string) string {
	rest := " " + strings.Join(o.attachArgs(kind), " ")
	switch shell {
	case shPS:
		return "& " + psQuote(o.Bin) + rest
	case shCmd:
		return `"` + o.Bin + `"` + rest
	}
	return posixQuote(o.Bin) + rest
}

// osShell is the shell that runs hook commands of agents that use bash on
// Linux and macOS and PowerShell on Windows.
func (o Options) osShell() string {
	if o.OS == "windows" {
		return shPS
	}
	return shPOSIX
}

// otelValue is the OTEL_RESOURCE_ATTRIBUTES value for the tag.
func (o Options) otelValue() string {
	return otelenv.Merge("", []otelenv.Attr{
		{Key: otelenv.KeyID, Value: o.TagID},
		{Key: otelenv.KeyKID, Value: o.KID},
		{Key: otelenv.KeyAgentID, Value: o.TagID},
		{Key: otelenv.KeyAgentName, Value: o.AgentName},
	})
}

// homePath names a file below the user's home directory on the target OS.
func homePath(osName, rel string) string {
	if osName == "windows" {
		return `%USERPROFILE%\` + strings.ReplaceAll(rel, "/", `\`)
	}
	return "~/" + rel
}

// joinPath joins a directory and a name with the target OS's separator.
func joinPath(osName, dir, name string) string {
	if osName == "windows" {
		return dir + `\` + name
	}
	return dir + "/" + name
}

// pick returns the value for the target OS.
func pick(osName, linux, darwin, windows string) string {
	switch osName {
	case "darwin":
		return darwin
	case "windows":
		return windows
	}
	return linux
}

// marshal renders v as JSON with 2-space indent, no HTML escaping and a
// trailing newline. Struct fields keep their order and map keys are sorted,
// so the output is deterministic.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// jsonString renders s as a JSON string literal.
func jsonString(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// hook is one command hook in the shape Claude Code, Codex and Gemini CLI
// share (fields that a product does not use are left empty).
type hook struct {
	Name    string   `json:"name,omitempty"`
	Type    string   `json:"type"`
	Command string   `json:"command"`
	Args    []string `json:"args,omitempty"`
	Timeout int      `json:"timeout"`
}

// hookGroup is a matcher group: a list of hooks.
type hookGroup struct {
	Hooks []hook `json:"hooks"`
}

// hookEvents is the "hooks" object of those products: events by name.
type hookEvents map[string][]hookGroup

// blockingEvents are the events a fail-closed attach is also installed on
// (besides SessionStart) for the agents whose prompt event can block.
const (
	evSessionStart = "SessionStart"
	evPrompt       = "UserPromptSubmit"
)

// events builds the hook events: SessionStart, and with fail-closed also
// UserPromptSubmit, both running h.
func events(failClosed bool, h hook) hookEvents {
	ev := hookEvents{evSessionStart: {{Hooks: []hook{h}}}}
	if failClosed {
		ev[evPrompt] = []hookGroup{{Hooks: []hook{h}}}
	}
	return ev
}

// Text renders the plan for people: each file under a "== <Dest>" line, then
// the enforcement paragraph and the notes. Output is deterministic.
func (p *Plan) Text() string {
	var b strings.Builder
	for _, f := range p.Files {
		b.WriteString("== " + f.Dest + "\n")
		b.Write(f.Content)
		if len(f.Content) > 0 && f.Content[len(f.Content)-1] != '\n' {
			b.WriteByte('\n')
		}
		if f.Note != "" {
			b.WriteString("install: " + f.Note + "\n")
		}
		b.WriteByte('\n')
	}
	b.WriteString("== " + p.Agent + ": what this enforces\n")
	if p.Enforced {
		b.WriteString("enforced: yes, per the vendor's documentation (not live-tested)\n")
	} else {
		b.WriteString("enforced: no\n")
	}
	b.WriteString(p.Enforcement + "\n")
	if len(p.Notes) > 0 {
		b.WriteString("\nnotes:\n")
		for _, n := range p.Notes {
			b.WriteString("- " + n + "\n")
		}
	}
	return b.String()
}
