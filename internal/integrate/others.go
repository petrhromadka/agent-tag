package integrate

import "strings"

func geminiPlan(o Options) (*Plan, error) {
	h := hook{Name: "agent-tag", Type: "command", Command: o.command(o.osShell(), GeminiCLI), Timeout: hookTimeout * 1000}
	ev := events(false, h)
	o.addToolHooks(ev, func(e string) hook {
		return hook{Name: "agent-tag-" + strings.ToLower(e), Type: "command", Command: o.toolCommand(o.osShell(), GeminiCLI, e), Timeout: toolHookTimeout * 1000}
	})
	content, err := marshal(struct {
		Hooks hookEvents `json:"hooks"`
	}{ev})
	if err != nil {
		return nil, err
	}
	f := File{Content: content}
	if o.Managed {
		f.Name = "settings.json"
		f.Dest = pick(o.OS, "/etc/gemini-cli/settings.json", "/Library/Application Support/GeminiCli/settings.json", `C:\ProgramData\gemini-cli\settings.json`)
		f.Note = "Merge it into an existing system settings.json."
	} else {
		f.Name = "settings.json"
		f.Dest = homePath(o.OS, ".gemini/settings.json")
		f.Note = "Merge it into the existing settings.json."
	}
	p := &Plan{
		Agent:    "Gemini CLI",
		Enforced: false,
		Enforcement: "Not enforceable. System hook arrays are concatenated with user ones, but a user can disable a hook by name or command in hooksConfig.disabled, can point GEMINI_CLI_SYSTEM_SETTINGS_PATH at another file, and hooks are skipped in untrusted folders. " +
			"SessionStart is advisory and never blocks, so an attached Gemini session is a claim, not a gate. " + unverified,
		Files: []File{f},
		Notes: []string{
			"Gemini CLI runs hook commands through bash on Linux and macOS and PowerShell on Windows; the timeout is in milliseconds.",
			"Fail-closed is not available: " + noBlock(GeminiCLI) + ".",
			"Gemini CLI has its own telemetry settings; whether it honours OTEL_RESOURCE_ATTRIBUTES is unverified, so no attributes are set.",
		},
	}
	p.Notes = append(p.Notes, o.auditNotes()...)
	return p, nil
}

// copilotHook is one command hook of GitHub Copilot CLI.
type copilotHook struct {
	Type       string `json:"type"`
	Bash       string `json:"bash,omitempty"`
	PowerShell string `json:"powershell,omitempty"`
	TimeoutSec int    `json:"timeoutSec"`
}

func copilotPlan(o Options) (*Plan, error) {
	h := copilotHook{Type: "command", TimeoutSec: hookTimeout}
	if o.OS == "windows" {
		h.PowerShell = o.command(shPS, CopilotCLI)
	} else {
		h.Bash = o.command(shPOSIX, CopilotCLI)
	}
	hooks := map[string][]copilotHook{"sessionStart": {h}}
	for _, e := range o.auditEvents() {
		th := copilotHook{Type: "command", TimeoutSec: toolHookTimeout}
		// Any non-zero status denies a preToolUse call, so a missing binary
		// (status 127) must not be able to: the command ends in a success.
		// Status 2 is the hook's own refusal of a call that waits for an
		// approval (docs/approvals.md); before the tool runs it is passed on.
		pre := e == tools(CopilotCLI).Pre
		if o.OS == "windows" {
			th.PowerShell = o.toolCommand(shPS, CopilotCLI, e) + "; exit 0"
			if pre {
				th.PowerShell = o.toolCommand(shPS, CopilotCLI, e) + "; if ($LASTEXITCODE -eq 2) { exit 2 }; exit 0"
			}
		} else {
			th.Bash = o.toolCommand(shPOSIX, CopilotCLI, e) + " || true"
			if pre {
				th.Bash = o.toolCommand(shPOSIX, CopilotCLI, e) + `; rc=$?; if [ "$rc" -eq 2 ]; then exit 2; fi; exit 0`
			}
		}
		hooks[e] = []copilotHook{th}
	}
	content, err := marshal(struct {
		Version int                      `json:"version"`
		Hooks   map[string][]copilotHook `json:"hooks"`
	}{1, hooks})
	if err != nil {
		return nil, err
	}
	f := File{Name: "agent-tag.json", Content: content}
	p := &Plan{Agent: "GitHub Copilot CLI"}
	if o.Managed {
		f.Dest = pick(o.OS, "/etc/github-copilot/policy.d/agent-tag.json", "/etc/github-copilot/policy.d/agent-tag.json", `C:\ProgramData\GitHub\Copilot\policy.d\agent-tag.json`)
		f.Note = "Install it as a policy hook file. On Linux and macOS it must be owned by root and not writable by group or others."
		p.Enforced = true
		p.Enforcement = "Per the vendor's hooks configuration documentation, policy hooks load before all others, cannot be disabled by disableAllHooks and cannot be modified by end users; on POSIX the file must be root-owned and not group- or world-writable. " +
			"What is not enforced: timeouts are fail-open and sessionStart cannot block, so the attach itself is not a gate. " + unverified
	} else {
		f.Dest = homePath(o.OS, ".copilot/hooks/agent-tag.json")
		f.Note = "Place it in the hooks directory of the user."
		p.Enforcement = "Nothing is enforced: this is a user hook file, which the user can remove or disable (disableAllHooks). For enforcement use --managed. " + unverified
	}
	p.Files = []File{f}
	p.Notes = []string{
		"Fail-closed is not available: " + noBlock(CopilotCLI) + ".",
		"VS Code agent mode shares this hook harness; there no Copilot CLI process is above the hook, so attach finds no agent and changes nothing.",
		"Copilot CLI reportedly honours OTEL_RESOURCE_ATTRIBUTES (second-hand, unverified), but no hook setting carries environment variables, so none is set.",
	}
	p.Notes = append(p.Notes, o.auditNotes()...)
	if o.Audit {
		p.Notes = append(p.Notes, "Copilot CLI denies a preToolUse call when its hook exits with any non-zero status. 'agent-tag hook' exits 0, except status 2 for a call that a require_approval rule holds (docs/approvals.md). The generated preToolUse command passes status 2 on and turns every other status into 0, so that a missing or moved agent-tag binary cannot deny tool calls; the other events end in '|| true' (PowerShell: '; exit 0').")
	}
	return p, nil
}

// cursorHook is one command hook of Cursor.
type cursorHook struct {
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

func cursorPlan(o Options) (*Plan, error) {
	hooks := map[string][]cursorHook{"sessionStart": {{Command: o.command(o.osShell(), Cursor), Timeout: hookTimeout}}}
	for _, e := range o.auditEvents() {
		hooks[e] = []cursorHook{{Command: o.toolCommand(o.osShell(), Cursor, e), Timeout: toolHookTimeout}}
	}
	content, err := marshal(struct {
		Version int                     `json:"version"`
		Hooks   map[string][]cursorHook `json:"hooks"`
	}{1, hooks})
	if err != nil {
		return nil, err
	}
	f := File{Name: "hooks.json", Content: content}
	if o.Managed {
		f.Dest = pick(o.OS, "/etc/cursor/hooks.json", "/Library/Application Support/Cursor/hooks.json", `C:\ProgramData\Cursor\hooks.json`)
		f.Note = "Merge it into an existing system hooks.json."
	} else {
		f.Dest = homePath(o.OS, ".cursor/hooks.json")
		f.Note = "Merge it into the existing hooks.json."
	}
	p := &Plan{
		Agent:    "Cursor",
		Enforced: false,
		Enforcement: "Not enforceable. The system file has the highest priority, but sessionStart is fire-and-forget (it never blocks, even with failClosed), users with administrator rights can remove the file, and sessionStart is not dispatched in ACP or cloud agents. " +
			"An attached Cursor session is a claim, not a gate. " + unverified,
		Files: []File{f},
		Notes: []string{
			"The Cursor editor's agent runs inside the editor, so attach (with --agent cursor, which is not a catalog kind) attaches to the nearest non-shell process above the hook: the editor process, or cursor-agent (kind cursor-agent) when the command line agent runs the hook. Issue the tag with --launch attach (any kind) or with both --launch attach:cursor and --launch attach:cursor-agent.",
			"Cursor runs hook commands through a POSIX shell on Linux and macOS and PowerShell on Windows.",
			"Fail-closed is not available: " + noBlock(Cursor) + ".",
			"Vendor pages now also describe a renamed product and a new terminal app with another hook layout (unverified).",
			"Cursor has no client-side OpenTelemetry, so no attributes are set.",
		},
	}
	p.Notes = append(p.Notes, o.auditNotes()...)
	return p, nil
}

// opencodeConfig is the part of opencode.json that agent-tag writes.
type opencodeConfig struct {
	Plugins []string `json:"plugins"`
}

const opencodePlugin = `// agent-tag attach for OpenCode (generated by agent-tag integrate)
import { spawn } from "node:child_process"
import { Plugin } from "@opencode/plugin"

const bin = @BIN@
const args = ["attach", "--agent", "opencode", "--tag", @TAG@]
@AUDIT_FUNCS@
export default Plugin.define({
  id: "agent-tag",
  setup(ctx) {
    const controller = new AbortController()
    void (async () => {
      for await (const event of ctx.event.subscribe({ types: ["session.created"], signal: controller.signal })) {
        const e: any = event
        const sessionID = e.sessionID ?? e.data?.sessionID ?? e.properties?.sessionID ?? ""
        const child = spawn(bin, args, { stdio: ["pipe", "ignore", "inherit"] })
        child.on("error", () => {})
        child.stdin.end(JSON.stringify({ hook_event_name: "session.created", session_id: sessionID }))
      }
    })()
@AUDIT_HOOKS@    return () => controller.abort()
  },
})
`

// opencodeAuditFuncs sends one tool event of OpenCode to 'agent-tag hook': the
// plugin builds the hook input itself, in the member names the other agents'
// hooks use.
const opencodeAuditFuncs = `
// Tool hooks (agent-tag integrate --audit): one 'agent-tag hook' per tool call, fire and forget.
function report(event: string, e: any) {
  try {
    const child = spawn(bin, ["hook", event, "--agent", "opencode", "--tag", @TAG@@RECORD@], { stdio: ["pipe", "ignore", "inherit"] })
    child.on("error", () => {})
    child.stdin.on("error", () => {})
    child.stdin.end(JSON.stringify({
      hook_event_name: event,
      session_id: e.sessionID ?? "",
      tool_use_id: e.id ?? "",
      tool_name: e.tool ?? "",
      tool_input: e.input ?? {},
      status: e.status,
      error: e.error?.message,
    }))
  } catch {}
}
`

const opencodeAuditHooks = `    void ctx.tool.hook("execute.before", (e: any) => report("execute.before", e))
    void ctx.tool.hook("execute.after", (e: any) => report("execute.after", e))
`

func opencodePlan(o Options) (*Plan, error) {
	funcs, hooks := "", ""
	if o.Audit {
		record := ""
		if o.RecordArgs {
			record = `, "--record-args"`
		}
		funcs = strings.NewReplacer("@RECORD@", record, "@TAG@", jsonString(o.TagID)).Replace(opencodeAuditFuncs)
		hooks = opencodeAuditHooks
	}
	src := strings.NewReplacer("@AUDIT_FUNCS@", funcs, "@AUDIT_HOOKS@", hooks, "@BIN@", jsonString(o.Bin), "@TAG@", jsonString(o.TagID)).Replace(opencodePlugin)
	var dir string
	if o.Managed {
		dir = pick(o.OS, "/opt/agent-tag/opencode-plugin", "/Library/Application Support/agent-tag/opencode-plugin", `C:\ProgramData\agent-tag\opencode-plugin`)
	} else {
		dir = homePath(o.OS, ".config/opencode/plugins/agent-tag")
	}
	p := &Plan{Agent: "OpenCode"}
	p.Files = []File{{
		Name:    "index.ts",
		Dest:    joinPath(o.OS, dir, "index.ts"),
		Content: []byte(src),
		Note:    "Install it as the plugin directory's index.ts (OpenCode 2.x server plugin API, not verified against a live OpenCode).",
	}}
	if o.Managed {
		cfg, err := marshal(opencodeConfig{Plugins: []string{dir}})
		if err != nil {
			return nil, err
		}
		p.Files = append(p.Files, File{
			Name:    "opencode.json",
			Dest:    pick(o.OS, "/etc/opencode/opencode.json", "/Library/Application Support/opencode/opencode.json", `%ProgramData%\opencode\opencode.json`),
			Content: cfg,
			Note:    "Merge it into an existing system opencode.json; configured local plugin paths must be directories.",
		})
		p.Enforced = true
		p.Enforcement = "Per the vendor's configuration documentation, managed settings (the system directories below) have the highest precedence, so users and projects cannot override the values they set, and the system plugins directory loads for every user. " +
			"What is not verified is the OpenCode 2.x plugin API the generated plugin targets, and that a user without administrator rights cannot take the plugin out by other means. " +
			"The plugin runs inside the OpenCode process, which attach finds as the agent. " + unverified
	} else {
		p.Enforcement = "Nothing is enforced: this is a user plugin, which the user can remove. Whether OpenCode loads plugins from this directory without listing it under \"plugins\" in the user's opencode.json is unverified. " + unverified
	}
	p.Notes = []string{
		"V1 plugins do not run in OpenCode 2.x; the plugin source targets the V2 API and is not verified against a live OpenCode.",
		"Fail-closed is not available: " + noBlock(OpenCode) + ".",
		"OpenCode honours OTEL_RESOURCE_ATTRIBUTES (documented) on its background service: opencode service set env OTEL_RESOURCE_ATTRIBUTES '" + o.otelValue() + "'",
	}
	p.Notes = append(p.Notes, o.auditNotes()...)
	return p, nil
}
