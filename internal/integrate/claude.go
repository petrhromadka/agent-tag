package integrate

// claudeEnv is the "env" object of Claude Code's settings.
type claudeEnv struct {
	OTel   string `json:"OTEL_RESOURCE_ATTRIBUTES"`
	Header string `json:"ANTHROPIC_CUSTOM_HEADERS,omitempty"`
}

// claudePermissions is the "permissions" object of Claude Code's settings.
type claudePermissions struct {
	// DisableBypassPermissionsMode "disable" makes bypassPermissions mode
	// and --dangerously-skip-permissions unavailable; in managed settings
	// a user cannot override it.
	DisableBypassPermissionsMode string `json:"disableBypassPermissionsMode"`
}

// claudeSettings is the part of Claude Code's settings that agent-tag writes.
type claudeSettings struct {
	Schema                string             `json:"$schema"`
	AllowManagedHooksOnly bool               `json:"allowManagedHooksOnly,omitempty"`
	Env                   claudeEnv          `json:"env"`
	Hooks                 hookEvents         `json:"hooks"`
	Permissions           *claudePermissions `json:"permissions,omitempty"`
}

const claudeSchema = "https://json.schemastore.org/claude-code-settings.json"

func claudePlan(o Options) (*Plan, error) {
	h := hook{Type: "command", Command: o.Bin, Args: o.attachArgs(ClaudeCode), Timeout: hookTimeout}
	ev := events(o.FailClosed, h)
	o.addToolHooks(ev, func(e string) hook {
		return hook{Type: "command", Command: o.Bin, Args: o.toolArgs(ClaudeCode, e), Timeout: toolHookTimeout}
	})
	cs := claudeSettings{
		Schema:                claudeSchema,
		AllowManagedHooksOnly: o.Managed,
		Env:                   claudeEnv{OTel: o.otelValue(), Header: o.Header},
		Hooks:                 ev,
	}
	if o.ForbidBypass {
		cs.Permissions = &claudePermissions{DisableBypassPermissionsMode: "disable"}
	}
	content, err := marshal(cs)
	if err != nil {
		return nil, err
	}
	p := &Plan{Agent: "Claude Code"}
	if o.Managed {
		p.Enforced = true
		p.Enforcement = "Managed settings are read from a location only an administrator can write, and allowManagedHooksOnly blocks user, project, local and plugin hooks while the managed hooks run; only managed settings can disable managed hooks. " +
			"So a user cannot remove or replace this hook without administrator rights. What it does not do: SessionStart cannot block a session, so by itself it only records the attachment. " + unverified
		if o.ForbidBypass {
			p.Enforcement += " permissions.disableBypassPermissionsMode = \"disable\" removes bypassPermissions mode and --dangerously-skip-permissions, and a user setting cannot override it."
		}
		p.Files = append(p.Files, File{
			Name:    "managed-settings.json",
			Dest:    pick(o.OS, "/etc/claude-code/managed-settings.json", "/Library/Application Support/ClaudeCode/managed-settings.json", `C:\Program Files\ClaudeCode\managed-settings.json`),
			Content: content,
			Note:    "Merge it into an existing managed-settings.json, or place it as a drop-in managed-settings.d/50-agent-tag.json next to it on versions that support drop-ins (lists and env merge).",
		})
	} else {
		p.Enforcement = "Nothing is enforced: this is a user settings file, which the user can edit or remove, and other hooks may run beside it. It tags sessions of users who keep it. For enforcement use --managed. " + unverified
		p.Files = append(p.Files, File{
			Name:    "settings.json",
			Dest:    homePath(o.OS, ".claude/settings.json"),
			Content: content,
			Note:    "Merge it into the existing settings.json (hooks lists and env entries add up; an existing OTEL_RESOURCE_ATTRIBUTES must be merged by hand).",
		})
	}
	p.Notes = append(p.Notes,
		"The hook uses the exec form (command and args, no shell), which needs Claude Code v2.1.139 or later; on Windows command must be a real .exe, which agent-tag.exe is.",
	)
	if o.FailClosed {
		p.Notes = append(p.Notes, "SessionStart can never block a session (exit status 2 only shows stderr), so fail-closed is implemented by the same attach on UserPromptSubmit, where exit status 2 blocks the prompt.")
	} else {
		p.Notes = append(p.Notes, "SessionStart can never block a session (exit status 2 only shows stderr). --fail-closed would add the same attach on UserPromptSubmit, where exit status 2 blocks the prompt.")
	}
	p.Notes = append(p.Notes,
		"The env entry replaces an OTEL_RESOURCE_ATTRIBUTES that a user sets in a lower settings layer: merge your own attributes into it. Claude Code honours OTEL_RESOURCE_ATTRIBUTES (documented) but strips OTEL_* variables from its hooks and tools.",
	)
	if o.OS != "windows" {
		p.addClaudeWrapper(o)
	} else {
		p.Notes = append(p.Notes, "VS Code extension: its claudeCode.claudeProcessWrapper setting takes a single executable and a .cmd wrapper may not start (Node refuses to spawn batch files without a shell), so no wrapper is generated. The SessionStart hook above also covers the extension, which runs the same claude binary.")
	}
	p.Notes = append(p.Notes, o.auditNotes()...)
	return p, nil
}

// addClaudeWrapper adds the VS Code extension's process wrapper script and
// the setting that points to it.
func (p *Plan) addClaudeWrapper(o Options) {
	dest := "~/.local/bin/agent-tag-claude-wrapper"
	if o.Managed {
		dest = "/usr/local/bin/agent-tag-claude-wrapper"
	}
	script := "#!/bin/sh\n# Claude Code VS Code extension process wrapper (generated by agent-tag integrate)\nexec " +
		posixQuote(o.Bin) + " wrap --tag " + o.TagID + " -- \"$@\"\n"
	setting, _ := marshal(map[string]string{"claudeCode.claudeProcessWrapper": dest})
	p.Files = append(p.Files,
		File{
			Name:    "agent-tag-claude-wrapper",
			Dest:    dest,
			Content: []byte(script),
			Exec:    true,
			Note:    "Install it executable (mode 0755).",
		},
		File{
			Name:    "vscode-settings.json",
			Dest:    "VS Code user or workspace settings.json",
			Content: setting,
			Note:    "Merge it into the VS Code settings; where the path starts with ~, write the absolute home directory instead.",
		},
	)
	p.Notes = append(p.Notes, "VS Code extension: it starts the wrapper with the bundled claude binary's path and its arguments. With a wrapper set the extension skips its update check and some features (reported in anthropics/claude-code issues). The wrapper is optional: the SessionStart hook also covers the extension.")
}
