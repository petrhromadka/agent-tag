package catalog

import (
	"errors"
	"fmt"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/cmdline"
)

// Permission modes an agent can be started in. A tag's modes binding lists
// the ones its agent may run in; the modes are ordered, each one allows the
// ones below it.
const (
	// ModeInteractive is the agent's default: it asks a person before it
	// runs a tool that can change something.
	ModeInteractive = "interactive"
	// ModeAutoApprove lets the agent run some tools without asking: edits,
	// a list of tools, or every tool inside a sandbox.
	ModeAutoApprove = "auto-approve"
	// ModeBypass skips the permission prompts and, for some agents, the
	// sandbox: every tool call runs.
	ModeBypass = "bypass"
)

// Modes lists the permission modes from the strictest to the loosest.
var Modes = []string{ModeInteractive, ModeAutoApprove, ModeBypass}

// ModeRank orders the permission modes (interactive 0, auto-approve 1,
// bypass 2); an unknown name is -1.
func ModeRank(mode string) int {
	for i, m := range Modes {
		if m == mode {
			return i
		}
	}
	return -1
}

// UnsafeMode is one way to start an agent that skips or lowers its
// permission prompts: a command line flag, or a flag with the value that
// makes it unsafe ("--permission-mode bypassPermissions").
type UnsafeMode struct {
	// Mode is ModeAutoApprove or ModeBypass.
	Mode string `json:"mode"`
	// Flag is the flag as the vendor writes it, "--yolo".
	Flag string `json:"flag"`
	// Short is the one-letter form, "-y", when the vendor documents one.
	Short string `json:"short,omitempty"`
	// Value is the value the flag needs to be unsafe ("bypassPermissions");
	// empty means the flag alone is.
	Value string `json:"value,omitempty"`
	// Note says what the flag does, when the name does not.
	Note string `json:"note,omitempty"`
	// Source says where the fact comes from.
	Source string `json:"source"`
}

// UnsafeSetting is a place outside the command line that puts an agent in
// an unsafe mode: an environment variable, or a key of a configuration file
// the agent reads. A launcher checks the environment it passes on; the file
// settings are what a review of the agent's configuration looks for.
type UnsafeSetting struct {
	// Mode is ModeAutoApprove or ModeBypass.
	Mode string `json:"mode"`
	// Env is the name of the environment variable, or empty for a file.
	Env string `json:"env,omitempty"`
	// Path is the configuration file, written as in Config.Path.
	Path string `json:"path,omitempty"`
	// Key is the member of the file, a dotted path.
	Key string `json:"key,omitempty"`
	// Value is the value that makes it unsafe.
	Value string `json:"value"`
	// Note says what it does, when the name does not.
	Note string `json:"note,omitempty"`
	// Source says where the fact comes from.
	Source string `json:"source"`
}

// Lifecycle describes how a package manager starts the install scripts of
// the packages it installs (npm "postinstall"), so that an agent started
// below one can be told from an agent a person started.
type Lifecycle struct {
	// PackageManagers are image names of package managers: npm, pnpm, yarn
	// and bun, with the extensions their Windows shims have.
	PackageManagers []string `json:"package_managers"`
	// Runners are the interpreters that run a package manager written in
	// JavaScript: such a process is a package manager when its command line
	// names one of the Markers.
	Runners []string `json:"runners"`
	// Markers identify a package manager on a runner's command line: the file
	// name, without extension, of the script the runner runs ("npm-cli",
	// "pnpm"); one that ends in "-" matches a prefix ("yarn-" for yarn
	// berry's yarn-4.5.0.cjs).
	Markers []string `json:"markers"`
	// Verbs are the package manager commands that run the lifecycle scripts
	// of packages ("install", "ci", "add", ...). A command that starts a
	// package's program on purpose ("exec", "dlx", "npx") is not among them.
	Verbs []string `json:"verbs"`
	// Scripts are the lifecycle script names that "run" starts like an
	// install does ("postinstall", "prepare", ...).
	Scripts []string `json:"scripts"`
	// Source says where the facts come from.
	Source string `json:"source,omitempty"`
}

func (a *Agent) checkUnsafe() error {
	for i, u := range a.UnsafeModes {
		bad := func(format string, args ...any) error {
			return fmt.Errorf("agent %s: unsafe_modes %d (%s): %s", a.Name, i+1, u.Flag, fmt.Sprintf(format, args...))
		}
		if u.Mode != ModeAutoApprove && u.Mode != ModeBypass {
			return bad("mode must be auto-approve or bypass")
		}
		if !strings.HasPrefix(u.Flag, "-") || strings.ContainsAny(u.Flag, " =") {
			return bad("flag must start with - and hold no space or =")
		}
		if u.Short != "" && (len(u.Short) != 2 || u.Short[0] != '-' || u.Short[1] == '-') {
			return bad("short must be one letter after a single -")
		}
		if u.Source == "" {
			return bad("a source is required")
		}
	}
	for i, s := range a.UnsafeSettings {
		bad := func(format string, args ...any) error {
			return fmt.Errorf("agent %s: unsafe_settings %d: %s", a.Name, i+1, fmt.Sprintf(format, args...))
		}
		if s.Mode != ModeAutoApprove && s.Mode != ModeBypass {
			return bad("mode must be auto-approve or bypass")
		}
		if (s.Env == "") == (s.Path == "") {
			return bad("name an env variable or a path, not both")
		}
		if s.Path != "" && s.Key == "" {
			return bad("a file setting needs a key")
		}
		if s.Value == "" || s.Source == "" {
			return bad("a value and a source are required")
		}
	}
	return nil
}

func (l *Lifecycle) check() error {
	if l == nil {
		return nil
	}
	if len(l.PackageManagers) == 0 || len(l.Verbs) == 0 {
		return errors.New("lifecycle: package_managers and verbs are required")
	}
	return nil
}

// UnsafeHit is an unsafe flag or setting found on a command line or in an
// environment.
type UnsafeHit struct {
	// Mode is ModeAutoApprove or ModeBypass.
	Mode string `json:"mode"`
	// Spelling is the flag as the catalog writes it, with its value:
	// "--permission-mode bypassPermissions".
	Spelling string `json:"flag"`
	// Env is true for an environment variable.
	Env bool `json:"env,omitempty"`
}

// Spelling returns the flag as a person writes it: "--yolo", or
// "--permission-mode bypassPermissions".
func (u UnsafeMode) Spelling() string {
	if u.Value == "" {
		return u.Flag
	}
	return u.Flag + " " + u.Value
}

// Pattern is a piece of text a command line holds when it has an unsafe flag.
type Pattern struct {
	Text string
	// Word is set for a short flag, which only counts as a whole argument:
	// a rule matches " -y " and a command line that ends in " -y".
	Word bool
}

// Patterns returns the texts a rule looks for in a command line to find
// this flag: the long flag alone, or with its value after a space or an
// equals sign; and the short form, when there is one, as a whole word. A flag
// with a value also has the spellings with the value in double or single
// quotes (--permission-mode "bypassPermissions"): a shell that runs
// sh -c "..." and Windows' cmd.exe leave the quotes on the process's command
// line, where a rule that looks for the bare value does not see them.
func (u UnsafeMode) Patterns() []Pattern {
	var out []Pattern
	add := func(flag string, word bool) {
		if u.Value == "" {
			out = append(out, Pattern{flag, word})
			return
		}
		out = append(out, Pattern{flag + " " + u.Value, word})
		if !word {
			out = append(out, Pattern{flag + "=" + u.Value, false})
		}
		for _, q := range []string{`"`, `'`} {
			out = append(out, Pattern{flag + " " + q + u.Value + q, word})
			if !word {
				out = append(out, Pattern{flag + "=" + q + u.Value + q, false})
			}
		}
	}
	add(u.Flag, !strings.HasPrefix(u.Flag, "--"))
	if u.Short != "" {
		add(u.Short, true)
	}
	return out
}

// UnsafeOnArgs returns the unsafe flags among the arguments of an agent's
// command line, in catalog order. args holds the arguments after the
// program's name (the program's own name is harmless anyway). A boolean flag
// written "--yolo=false" is off.
func (a *Agent) UnsafeOnArgs(args []string) []UnsafeHit {
	var hits []UnsafeHit
	for _, u := range a.UnsafeModes {
		if matchFlag(u, args) {
			hits = append(hits, UnsafeHit{Mode: u.Mode, Spelling: u.Spelling()})
		}
	}
	return hits
}

// UnsafeOnCommandLine splits a recorded command line and returns the unsafe
// flags in it, as UnsafeOnArgs does.
func (a *Agent) UnsafeOnCommandLine(commandLine string) []UnsafeHit {
	if len(a.UnsafeModes) == 0 {
		return nil
	}
	return a.UnsafeOnArgs(cmdline.Split(commandLine))
}

// UnsafeOnEnv returns the environment variables of environ ("NAME=value")
// that put the agent in an unsafe mode.
func (a *Agent) UnsafeOnEnv(environ []string) []UnsafeHit {
	var hits []UnsafeHit
	for _, s := range a.UnsafeSettings {
		if s.Env == "" {
			continue
		}
		for _, kv := range environ {
			if name, v, ok := strings.Cut(kv, "="); ok && name == s.Env && sameValue(v, s.Value) {
				hits = append(hits, UnsafeHit{Mode: s.Mode, Spelling: s.Env + "=" + s.Value, Env: true})
				break
			}
		}
	}
	return hits
}

// WorstMode returns the loosest mode among the hits, or ModeInteractive
// when there are none.
func WorstMode(hits []UnsafeHit) string {
	worst := ModeInteractive
	for _, h := range hits {
		if ModeRank(h.Mode) > ModeRank(worst) {
			worst = h.Mode
		}
	}
	return worst
}

// ModeAllowed reports whether a tag whose modes binding is allowed (empty:
// interactive only) lets an agent run in mode: the loosest mode the tag
// lists allows every mode below it.
func ModeAllowed(allowed []string, mode string) bool {
	loosest := 0
	for _, m := range allowed {
		if r := ModeRank(m); r > loosest {
			loosest = r
		}
	}
	return ModeRank(mode) <= loosest
}

func matchFlag(u UnsafeMode, args []string) bool {
	for i, arg := range args {
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		name, val, hasVal := strings.Cut(arg, "=")
		if name != u.Flag && (u.Short == "" || name != u.Short) {
			continue
		}
		if u.Value == "" {
			if hasVal && isOff(val) {
				continue
			}
			return true
		}
		if !hasVal {
			if i+1 >= len(args) {
				continue
			}
			val = args[i+1]
		}
		if sameValue(val, u.Value) {
			return true
		}
	}
	return false
}

// isOff reports whether the value of a boolean flag switches it off.
func isOff(v string) bool {
	switch strings.ToLower(v) {
	case "false", "0", "no", "off":
		return true
	}
	return false
}

// sameValue compares a flag's value with the catalog's, ignoring case,
// quotes and spaces: shells and agents write `sandbox_mode="danger-full-access"`
// and `sandbox_mode=danger-full-access` for one thing.
func sameValue(got, want string) bool {
	clean := func(s string) string {
		return strings.ToLower(strings.NewReplacer(`"`, "", `'`, "", " ", "").Replace(s))
	}
	return clean(got) == clean(want)
}

// UnsafeAgents returns the agents that have unsafe modes, in catalog order.
func (c *Catalog) UnsafeAgents() []*Agent {
	var out []*Agent
	for i := range c.Agents {
		if len(c.Agents[i].UnsafeModes) > 0 {
			out = append(out, &c.Agents[i])
		}
	}
	return out
}

// PackageManager reports whether a process is a package manager that runs
// install scripts: by its image name, or as a runner (node) whose command
// line holds one of the lifecycle markers. It returns the package manager's
// name ("npm") for messages, or "" when the process is none.
func (c *Catalog) PackageManager(name, commandLine string) string {
	l := c.Lifecycle
	if l == nil {
		return ""
	}
	lname := strings.ToLower(name)
	for _, pm := range l.PackageManagers {
		if strings.EqualFold(pm, name) {
			return pmName(lname)
		}
	}
	for _, r := range l.Runners {
		if !strings.EqualFold(r, name) {
			continue
		}
		// The script a runner runs is its first argument that is not a flag.
		// npm, pnpm and yarn retitle their process, so the command line can
		// start with the package manager's name instead of the runner's.
		args := cmdline.Split(commandLine)
		if len(args) > 0 && scriptStem(args[0]) == strings.TrimSuffix(strings.ToLower(r), ".exe") {
			args = args[1:]
		}
		for _, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			stem := scriptStem(a)
			for _, m := range l.Markers {
				if stem == m || (strings.HasSuffix(m, "-") && strings.HasPrefix(stem, m)) {
					return pmFromMarker(m)
				}
			}
			break
		}
	}
	return ""
}

// scriptStem returns the lower case file name of a script path without its
// extension: "/usr/lib/node_modules/npm/bin/npm-cli.js" is "npm-cli".
func scriptStem(path string) string {
	p := normalize(path)
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	for _, ext := range []string{".js", ".cjs", ".mjs"} {
		p = strings.TrimSuffix(p, ext)
	}
	return p
}

// pmName turns an image name into the package manager's: "npm.cmd" is npm.
func pmName(lname string) string {
	for _, ext := range []string{".exe", ".cmd", ".ps1", ".cjs", ".js"} {
		lname = strings.TrimSuffix(lname, ext)
	}
	return lname
}

// pmFromMarker names the package manager a marker belongs to ("npm-cli.js"
// is npm's, ".yarn/releases/" is yarn's).
func pmFromMarker(m string) string {
	l := strings.ToLower(m)
	switch {
	case strings.Contains(l, "pnpm"):
		return "pnpm"
	case strings.Contains(l, "yarn"):
		return "yarn"
	case strings.Contains(l, "bun"):
		return "bun"
	}
	return "npm"
}

// RunsLifecycle reports whether a package manager's command line runs the
// lifecycle scripts of packages: an install-like command, or "run" of a
// lifecycle script. A command line with no verb (a package manager the
// telemetry recorded without arguments) counts, because nothing says it did
// not. The second result says which verb or script decided, for messages.
func (c *Catalog) RunsLifecycle(commandLine string) (bool, string) {
	l := c.Lifecycle
	if l == nil {
		return false, ""
	}
	args := cmdline.Split(commandLine)
	// Skip the program, a runner's script and the flags in front of the verb.
	verb, rest := "", []string(nil)
	for i, a := range args {
		if i == 0 || strings.HasPrefix(a, "-") || strings.ContainsAny(a, `/\`) || strings.Contains(strings.ToLower(a), "npm-cli") {
			continue
		}
		verb, rest = strings.ToLower(a), args[i+1:]
		break
	}
	if verb == "" {
		return true, ""
	}
	for _, v := range l.Verbs {
		if verb == v {
			return true, verb
		}
	}
	if verb == "run" || verb == "run-script" || verb == "rum" || verb == "urn" {
		for _, a := range rest {
			if strings.HasPrefix(a, "-") {
				continue
			}
			for _, s := range l.Scripts {
				if strings.EqualFold(a, s) {
					return true, verb + " " + a
				}
			}
			break
		}
	}
	return false, verb
}
