package managed

import (
	"encoding/json"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/integrate"
	"github.com/petrhromadka/agent-tag/internal/inventory"
)

// Weaknesses reads a deployed settings file and lists what it lacks of what
// a managed file must hold, as sentences; none means it holds all of it.
//
// A managed file must: run 'agent-tag attach' on SessionStart and
// 'agent-tag hook <event>' on every tool event of the agent, keep user and
// project hooks from running (allowManagedHooksOnly), and not allow the
// bypass mode. More than that is fine: an administrator may add rules.
func Weaknesses(kind string, data []byte) []string {
	switch kind {
	case integrate.ClaudeCode:
		return claudeWeaknesses(data)
	case integrate.Codex:
		return codexWeaknesses(data)
	}
	return []string{"agent " + kind + " has no managed settings check"}
}

// requiredHooks are the hook entries a managed file must hold, by event: the
// attach on SessionStart and the tool hook on each of the agent's tool
// events.
func requiredHooks(kind string) []hookReq {
	reqs := []hookReq{{event: "SessionStart", verb: "attach"}}
	if s, ok := integrate.SupportFor(kind); ok {
		for _, ev := range s.Tools.Events() {
			reqs = append(reqs, hookReq{event: ev, verb: "hook", arg: ev})
		}
	}
	return reqs
}

type hookReq struct {
	event string // the hook event the entry is under
	verb  string // the agent-tag command: attach or hook
	arg   string // the argument after the verb, "" for none
}

func (r hookReq) String() string {
	s := "'agent-tag " + r.verb
	if r.arg != "" {
		return s + " " + r.arg + "' (the tool hook)"
	}
	return s + "' on " + r.event
}

func claudeWeaknesses(data []byte) []string {
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		return []string{"not valid JSON (" + err.Error() + "): Claude Code ignores it"}
	}
	var out []string
	if b, _ := doc["allowManagedHooksOnly"].(bool); !b {
		out = append(out, "allowManagedHooksOnly is not true: user, project and local hooks run beside the managed ones and can add or replace them")
	}
	perm, _ := doc["permissions"].(map[string]any)
	if v, _ := perm["disableBypassPermissionsMode"].(string); v != "disable" {
		out = append(out, "permissions.disableBypassPermissionsMode is not \"disable\": bypassPermissions mode and --dangerously-skip-permissions are allowed")
	}
	hooks, _ := doc["hooks"].(map[string]any)
	for _, req := range requiredHooks(integrate.ClaudeCode) {
		if !hasHook(hooks[req.event], req) {
			out = append(out, req.String()+" is missing")
		}
	}
	return out
}

func codexWeaknesses(data []byte) []string {
	v, err := inventory.ParseTOML(data)
	if err != nil {
		return []string{"not valid TOML (" + err.Error() + "): Codex ignores it"}
	}
	doc, _ := v.(map[string]any)
	var out []string
	if b, _ := doc["allow_managed_hooks_only"].(bool); !b {
		out = append(out, "allow_managed_hooks_only is not true: user, project, session and plugin hooks run beside the managed ones")
	}
	if f, _ := doc["features"].(map[string]any); f["hooks"] != true {
		out = append(out, "[features] hooks is not true: a user can switch hooks off")
	}
	modes, ok := doc["allowed_sandbox_modes"].([]any)
	switch {
	case !ok || len(modes) == 0:
		out = append(out, "allowed_sandbox_modes is not set: the sandbox can be switched off (danger-full-access, --yolo)")
	default:
		for _, m := range modes {
			if m == "danger-full-access" {
				out = append(out, "allowed_sandbox_modes allows danger-full-access: the sandbox can be switched off (--yolo)")
			}
		}
	}
	hooks, _ := doc["hooks"].(map[string]any)
	for _, req := range requiredHooks(integrate.Codex) {
		if !hasHook(hooks[req.event], req) {
			out = append(out, req.String()+" is missing")
		}
	}
	return out
}

// hasHook reports whether the matcher groups of an event hold a command hook
// that runs the required agent-tag command.
func hasHook(groups any, req hookReq) bool {
	list, _ := groups.([]any)
	for _, g := range list {
		group, _ := g.(map[string]any)
		hs, _ := group["hooks"].([]any)
		for _, h := range hs {
			hook, _ := h.(map[string]any)
			if t, _ := hook["type"].(string); t != "" && t != "command" {
				continue
			}
			var tokens []string
			for _, key := range []string{"command", "command_windows"} {
				if cmd, ok := hook[key].(string); ok {
					tokens = append(tokens, commandTokens(cmd)...)
				}
			}
			if args, ok := hook["args"].([]any); ok {
				for _, a := range args {
					if s, ok := a.(string); ok {
						tokens = append(tokens, s)
					}
				}
			}
			if runsAgentTag(tokens, req) {
				return true
			}
		}
	}
	return false
}

// commandTokens splits a hook command line into words, dropping the quotes
// and the call operator of PowerShell; a path with a space becomes two
// words, which is enough to find the program's name and the verb after it.
func commandTokens(cmd string) []string {
	var out []string
	for _, w := range strings.Fields(cmd) {
		w = strings.Trim(w, `'"`)
		if w == "" || w == "&" {
			continue
		}
		out = append(out, w)
	}
	return out
}

// runsAgentTag reports whether the words hold the agent-tag program followed
// by the required verb and argument.
func runsAgentTag(tokens []string, req hookReq) bool {
	for i, t := range tokens {
		base := t
		if j := strings.LastIndexAny(base, `/\`); j >= 0 {
			base = base[j+1:]
		}
		if base != "agent-tag" && base != "agent-tag.exe" {
			continue
		}
		if i+1 >= len(tokens) || tokens[i+1] != req.verb {
			continue
		}
		if req.arg == "" || (i+2 < len(tokens) && tokens[i+2] == req.arg) {
			return true
		}
	}
	return false
}
