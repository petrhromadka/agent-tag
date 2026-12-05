package integrate

import "strings"

// How an agent product lets agent-tag attach to it, as a Support.Mechanism.
const (
	// MechHook is a configuration file that runs a command at session start.
	MechHook = "hook"
	// MechPlugin is a plugin that the agent loads and that runs the command.
	MechPlugin = "plugin"
	// MechNone is no hook and no plugin: only 'agent-tag run' and 'wrap'
	// (a shell alias or a launcher script) tag the agent.
	MechNone = "none"
)

// How far an agent product enforces the hook, as a Support.Enforcement.
const (
	// EnforcedManaged: an administrator-owned configuration forces the hook
	// and users cannot remove it, per the vendor's documentation.
	EnforcedManaged = "enforced"
	// Unverified: a machine-wide configuration exists, but whether a user
	// can remove or override it is not documented.
	Unverified = "unverified"
	// Bypassable: users, projects or the agent itself can switch the hook
	// off, or no machine-wide level exists. An attach is a claim.
	Bypassable = "bypassable"
	// NotApplicable: there is no hook to enforce.
	NotApplicable = "-"
)

// Support says how one catalog agent gets tagged without 'agent-tag run', and
// how far that can be trusted. It is the single statement behind
// 'agent-tag catalog', docs/attach.md and the plans Generate builds; tests
// pin the three together, and fail for a catalog agent that is missing here.
type Support struct {
	// Kind is the agent's catalog kind.
	Kind string
	// Integrate is the name 'agent-tag integrate' takes for the agent, ""
	// when there is nothing to generate.
	Integrate string
	// Mechanism is MechHook, MechPlugin or MechNone.
	Mechanism string
	// Event is the lifecycle event the attach runs on ("SessionStart").
	Event string
	// Enforcement is EnforcedManaged, Unverified, Bypassable or NotApplicable.
	Enforcement string
	// Machine says whether the agent has a machine-wide, administrator-owned
	// place for the hook, so that 'integrate --managed' has something to
	// generate. Without one only per-user files exist.
	Machine bool
	// FailClosed says whether --fail-closed can block anything.
	FailClosed bool
	// Wrapper names the documented process wrapper or launcher setting that
	// 'agent-tag wrap' fits into, "" when there is none.
	Wrapper string
	// Note says in a sentence why there is no hook, for an agent without one.
	Note string
	// Bypass lists the ways a user gets around the hook, each a sentence.
	Bypass []string
}

// Hooked reports whether 'agent-tag integrate' can generate a hook or plugin
// for the agent.
func (s Support) Hooked() bool { return s.Mechanism != MechNone && s.Integrate != "" }

// Summary is a short phrase for tables: "hook, enforced", "hook, bypassable",
// "none (run, wrap)".
func (s Support) Summary() string {
	if !s.Hooked() {
		return "none (run, wrap)"
	}
	return s.Mechanism + ", " + s.Enforcement
}

// supports lists every catalog agent, in catalog order. Statements follow the
// vendors' documentation as read on 2026-12-04 and 2026-12-05 and are not
// live-tested.
var supports = []Support{
	{
		Kind: "claude-code", Integrate: ClaudeCode, Mechanism: MechHook, Event: "SessionStart", Enforcement: EnforcedManaged, Machine: true, FailClosed: true,
		Wrapper: "claudeCode.claudeProcessWrapper (VS Code extension)",
		Bypass: []string{
			"A copy of the agent that does not read the machine-wide managed settings (another install, an older version) runs untagged.",
			"SessionStart cannot block a session; with --fail-closed a second hook on UserPromptSubmit blocks the prompt instead.",
		},
	},
	{
		Kind: "codex", Integrate: Codex, Mechanism: MechHook, Event: "SessionStart", Enforcement: EnforcedManaged, Machine: true, FailClosed: true,
		Bypass: []string{
			"A copy of the agent that does not read the managed requirements.toml runs untagged.",
			"A failing SessionStart hook is only reported; with --fail-closed UserPromptSubmit blocks the prompt.",
			"Enforcement in the IDE extension and the desktop app is not verified.",
		},
	},
	{
		Kind: "gemini-cli", Integrate: GeminiCLI, Mechanism: MechHook, Event: "SessionStart", Enforcement: Bypassable, Machine: true,
		Bypass: []string{
			"A user can disable the hook by name in hooksConfig.disabled.",
			"GEMINI_CLI_SYSTEM_SETTINGS_PATH points the agent at another system settings file.",
			"Hooks do not run in untrusted folders.",
			"SessionStart is advisory and never blocks.",
		},
	},
	{
		Kind: "copilot-cli", Integrate: CopilotCLI, Mechanism: MechHook, Event: "sessionStart", Enforcement: EnforcedManaged, Machine: true,
		Bypass: []string{
			"sessionStart cannot block and hook timeouts are fail-open, so the attach is not a gate.",
			"VS Code agent mode shares the hook harness but has no Copilot CLI process above it: nothing is attached there.",
		},
	},
	{
		Kind: "antigravity", Integrate: Antigravity, Mechanism: MechHook, Event: "SessionStart", Enforcement: Bypassable,
		Bypass: []string{
			"The hooks.json file is the user's: they can delete it or set \"enabled\": false on the hook; no managed location, trust gate or lock is documented.",
			"A workspace's .agents/hooks.json is repository-controlled.",
			"Hooks fail open on any error, and SessionStart cannot block.",
		},
	},
	{
		Kind: "opencode", Integrate: OpenCode, Mechanism: MechPlugin, Event: "session.created", Enforcement: EnforcedManaged, Machine: true,
		Bypass: []string{
			"Managed settings have the highest precedence, so users and projects cannot override them; what is not verified is the OpenCode 2.x plugin API the generated plugin targets.",
			"1.x plugins do not run in 2.x, and the plugin cannot block the session.",
		},
	},
	{
		Kind: "cursor-agent", Integrate: Cursor, Mechanism: MechHook, Event: "sessionStart", Enforcement: Bypassable, Machine: true,
		Bypass: []string{
			"sessionStart is fire-and-forget: it never blocks, even with failClosed.",
			"A user with administrator rights can remove the system hooks.json.",
			"sessionStart is not dispatched in ACP or cloud agents.",
		},
	},
	{
		Kind: "aider", Mechanism: MechNone, Enforcement: NotApplicable,
		Note: "Aider has no session-start hook, lifecycle hook or plugin API, and no administrator-owned configuration level.",
		Bypass: []string{
			"Its --load file can run /commands at launch and --notifications-command runs after a reply, but neither is a session-start hook.",
			"A wrapper in front of aider is bypassed by running the Python entry script or python -m aider directly.",
		},
	},
	{
		Kind: "goose", Integrate: Goose, Mechanism: MechHook, Event: "SessionStart", Enforcement: Bypassable,
		Bypass: []string{
			"disabledPlugins in the user, project or local settings disables the plugin (local over project over user).",
			"A project plugin with the same name shadows the user plugin, and project plugins load without approval.",
			"GOOSE_PATH_ROOT moves the plugin directory; deleting the directory or a malformed hooks.json drops the hook.",
			"SessionStart is observe-only, and every hook failure is fail-open (on Windows a missing sh fails the hook).",
		},
	},
	{
		Kind: "crush", Integrate: Crush, Mechanism: MechHook, Event: "SessionStart", Enforcement: Bypassable, Machine: true,
		Bypass: []string{
			"/etc/crush/crush.json (Unix only) is read at the lowest priority: user and project configuration override it.",
			"crush --clean starts without system, global or project configuration; CRUSH_GLOBAL_CONFIG repoints it.",
			"Project configuration is trusted without an approval step. SessionStart is observe-only and fails open.",
		},
	},
	{
		Kind: "amp", Integrate: Amp, Mechanism: MechPlugin, Event: "session.start", Enforcement: Bypassable,
		Bypass: []string{
			"Project plugins (.amp/plugins) override same-name user plugins; no documented switch forces plugins on, and managed-settings.json has no plugin key.",
			"Plugins do not load in Spaces. session.start fires per thread and cannot block.",
			"The plugin API and the spawn call are not verified against a live Amp.",
		},
	},
	{
		Kind: "cline", Integrate: Cline, Mechanism: MechHook, Event: "TaskStart", Enforcement: Bypassable,
		Bypass: []string{
			"The CLI starts the TaskStart hook detached and never waits for it; a --yolo run (the default of one-shot and piped runs) switches hooks off.",
			"Deleting the hook file or relocating ~/.cline with CLINE_DIR removes it; there is no administrator-owned hooks directory.",
			"The VS Code extension runs in the editor's extension host and is not covered.",
		},
	},
	{
		Kind: "continue", Mechanism: MechNone, Enforcement: NotApplicable,
		Note: "Continue's CLI (cn) has a hooks engine with a SessionStart event, but no code calls it in the released versions read (1.5.47), so a hook would never run.",
		Bypass: []string{
			"The IDE extensions run inside the editor's extension host and have no process of their own.",
			"disableAllHooks in any of six settings files turns hooks off, should they ever run.",
		},
	},
	{
		Kind: "roo-code", Mechanism: MechNone, Enforcement: NotApplicable,
		Note: "Roo Code has no hook system, and runs inside the editor's extension host; its upstream repository was archived in 2026-05 (the successor is Zoo Code).",
		Bypass: []string{
			"The roo CLI runs the extension in a node process: 'agent-tag run' or 'wrap' in front of it tags that process.",
		},
	},
	{
		Kind: "kiro", Integrate: Kiro, Mechanism: MechHook, Event: "SessionStart", Enforcement: Bypassable, FailClosed: true,
		Bypass: []string{
			"The hook file is the user's: deleting it or \"enabled\": false removes it; a different agent profile or kiro-cli --v2 skips standalone hook files.",
			"Kiro has no administrator-owned hook level (Enterprise Management distributes rules, settings, steering, Skills and Powers).",
			"Any failing or slow hook is fail-open. The Kiro IDE is another product, and its SessionStart hooks were reported not to run.",
		},
	},
	{
		Kind: "qwen-code", Integrate: QwenCode, Mechanism: MechHook, Event: "SessionStart", Enforcement: Bypassable, Machine: true,
		Bypass: []string{
			"--safe-mode (QWEN_CODE_SAFE_MODE) and --bare turn all hooks off; disableAllHooks in user or project settings does too.",
			"QWEN_CODE_SYSTEM_SETTINGS_PATH and QWEN_HOME relocate the settings files, so even the system file can be sidestepped.",
			"Any hook failure is non-blocking.",
		},
	},
	{
		Kind: "windsurf", Integrate: Windsurf, Mechanism: MechHook, Event: "SessionStart", Enforcement: Bypassable, FailClosed: true,
		Bypass: []string{
			"The hooks are in the user's config.json (and in the repository's .devin/hooks.v1.json); Restricted Mode switches hooks off.",
			"The only managed route, required plugins, is best effort and fail-open; system.json carries no hooks.",
			"The legacy Cascade agent runs no Devin hooks.",
		},
	},
	{
		Kind: "droid", Integrate: Droid, Mechanism: MechHook, Event: "SessionStart", Enforcement: EnforcedManaged, Machine: true,
		Bypass: []string{
			"Per the docs, the system-managed settings.json is authoritative and users cannot weaken it; only an organization's hooksDisabled stops organization hooks.",
			"Not measured. A user hook in ~/.factory is dropped when an organization sets allowManagedHooksOnly, and a repository's settings can switch a user hook off.",
			"SessionStart cannot block, and a failing or slow hook fails open.",
		},
	},
	{
		Kind: "mistral-vibe", Integrate: MistralVibe, Mechanism: MechHook, Event: "session_start", Enforcement: Bypassable,
		Bypass: []string{
			"The hook file is the user's: VIBE_HOME elsewhere or deleting hooks.toml removes it; a same-name hook in a trusted project's .vibe/hooks.toml wins.",
			"No local administrator-owned hook file exists. Hooks fail open on error, timeout and unexpected stdout; session_start cannot block.",
		},
	},
	{
		Kind: "kimi-cli", Integrate: KimiCLI, Mechanism: MechHook, Event: "SessionStart", Enforcement: EnforcedManaged, Machine: true,
		Bypass: []string{
			"Per the docs, managed hooks run before user hooks and users cannot disable them; not measured.",
			"The managed layer is inactive when its directory does not exist, and a file that is not root-owned or is group-writable is skipped.",
			"The archived Python kimi-cli (kimi-legacy) reads ~/.kimi/config.toml and ignores this layer. SessionStart is observation-only.",
		},
	},
}

// Supports returns the attach support of every catalog agent, in catalog
// order.
func Supports() []Support {
	out := make([]Support, len(supports))
	copy(out, supports)
	return out
}

// SupportOf returns the attach support of the catalog agent with the kind.
func SupportOf(kind string) (Support, bool) {
	for _, s := range supports {
		if s.Kind == kind {
			return s, true
		}
	}
	return Support{}, false
}

// SupportFor returns the support entry that 'agent-tag integrate <agent>'
// generates configuration for, by the integrate name.
func SupportFor(agent string) (Support, bool) {
	for _, s := range supports {
		if s.Integrate != "" && strings.EqualFold(s.Integrate, agent) {
			return s, true
		}
	}
	return Support{}, false
}
