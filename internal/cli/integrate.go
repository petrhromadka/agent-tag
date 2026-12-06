package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/integrate"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// integrate prints, or with --out writes, the configuration that makes an
// agent product run 'agent-tag attach' from its hooks, and says which parts
// the agent can enforce.
func (a *App) integrate(args []string) int {
	fs, home := a.flags("integrate")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag integrate <agent> --tag <id> [--managed] [--fail-closed] [--audit [--record-args]] [--os linux|darwin|windows] [--bin <path>] [--header] [--out <dir>]\n\n"+
			"Agents: "+strings.Join(integrate.Agents(), ", ")+"\n\n"+
			"Prints the hook configuration that runs 'agent-tag attach' in the agent's session, and what\n"+
			"the agent can enforce. The output follows vendor documentation and is not tested live.\n\nFlags:\n")
		a.endUsage(fs)
	}
	ref := fs.String("tag", "", "tag id to attach (required); its key id and agent name are read from the signed tag when it is known")
	managed := fs.Bool("managed", false, "generate machine-wide, administrator-owned configuration instead of per-user configuration")
	failClosed := fs.Bool("fail-closed", false, "make attach fail with status 2 (and where the agent supports it, add a hook that can block)")
	audit := fs.Bool("audit", false, "also add the agent's tool-call hooks, which run 'agent-tag hook' to record every tool call in the action log (agents without tool hooks are refused)")
	recordArgs := fs.Bool("record-args", false, "with --audit: record the tool arguments in clear (default: a SHA-256 digest and a short summary only)")
	osName := fs.String("os", runtime.GOOS, "target operating system: linux, darwin or windows")
	bin := fs.String("bin", "", "absolute path of agent-tag on the target machines (default: this executable)")
	header := fs.Bool("header", false, "Claude Code only: also send the signed tag in a "+HeaderName+" header (ANTHROPIC_CUSTOM_HEADERS)")
	out := fs.String("out", "", "write the files into this directory instead of printing them")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 1 || *ref == "" {
		fs.Usage()
		return exitUsage
	}
	if !tag.IsID(*ref) {
		a.errorf("--tag must be a tag id (agt2_...), not %q", *ref)
		return exitUsage
	}
	o := integrate.Options{Agent: pos[0], TagID: *ref, OS: *osName, Managed: *managed, FailClosed: *failClosed, Audit: *audit, RecordArgs: *recordArgs}
	var err error
	if o.Bin, err = integrateBin(*bin, *osName); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	token := a.integrateTag(*home, &o)
	if *header {
		if token == "" {
			a.errorf("--header needs the signed tag, which is not available (see the note above)")
			return exitInvalid
		}
		o.Header = HeaderName + ": " + token
	}
	plan, err := integrate.Generate(o)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if *recordArgs {
		a.errorf("note: --record-args puts the arguments of every tool call, which can hold secrets, in clear into the action log")
	}
	if *header {
		a.errorf("note: --header puts the full signed tag into the settings file: a replayable credential that every local user who can read the file can use. " +
			"Claude Code sends the header to whatever ANTHROPIC_BASE_URL points to, so use it only with a gateway you control.")
	}
	if *asJSON && *out == "" {
		return a.printJSON(planJSON(plan))
	}
	if *out == "" {
		fmt.Fprint(a.Stdout, plan.Text())
		return exitOK
	}
	secret := ""
	if *header {
		secret = token
	}
	return a.writePlan(plan, *out, secret)
}

// planJSON is integrate's --json output: the plan with every file's content.
func planJSON(p *integrate.Plan) any {
	type file struct {
		Name    string `json:"name"`
		Dest    string `json:"dest"`
		Content string `json:"content"`
		Exec    bool   `json:"exec,omitempty"`
		Note    string `json:"note,omitempty"`
	}
	out := struct {
		Agent       string   `json:"agent"`
		Enforced    bool     `json:"enforced"`
		Enforcement string   `json:"enforcement"`
		Files       []file   `json:"files"`
		Notes       []string `json:"notes"`
	}{p.Agent, p.Enforced, p.Enforcement, []file{}, append([]string{}, p.Notes...)}
	for _, f := range p.Files {
		out.Files = append(out.Files, file{f.Name, f.Dest, string(f.Content), f.Exec, f.Note})
	}
	return out
}

// integrateTag fills the key id and agent name of o from the signed tag and
// returns its token. When the tag is not available it notes why, falls back
// to the key id embedded in the tag id, and returns "".
func (a *App) integrateTag(home string, o *integrate.Options) string {
	o.KID, _ = tag.KeyIDFromTagID(o.TagID)
	note := func(err error) {
		a.errorf("note: cannot read the signed tag %s (%v); the key id comes from the tag id and the agent name is left out", o.TagID, err)
	}
	s, ok := a.open(home)
	if !ok {
		return ""
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		note(err)
		return ""
	}
	token, _, err := v.resolve(s, o.TagID, a.Stdin)
	if err != nil {
		note(err)
		return ""
	}
	t, err := tag.Parse(token)
	if err != nil {
		note(err)
		return ""
	}
	o.KID, o.AgentName = t.KID, t.Agent
	return token
}

// integrateBin returns the agent-tag path to write into the configuration.
func integrateBin(bin, osName string) (string, error) {
	switch {
	case bin != "":
		return bin, nil
	case osName == runtime.GOOS:
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("cannot find this executable (%w): pass --bin", err)
		}
		return filepath.Abs(exe)
	case osName == "windows":
		return `C:\Program Files\agent-tag\agent-tag.exe`, nil
	}
	return "/usr/local/bin/agent-tag", nil
}

// writePlan writes the plan's files into dir and prints what it did. A
// file that holds secret (the signed tag of --header) is readable only by
// the caller, until an administrator installs it.
func (a *App) writePlan(plan *integrate.Plan, dir, secret string) int {
	dirMode := os.FileMode(0o755)
	if secret != "" {
		dirMode = 0o700
	}
	if err := os.MkdirAll(dir, dirMode); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	var written []map[string]string
	for _, f := range plan.Files {
		mode := os.FileMode(0o644)
		if f.Exec {
			mode = 0o755
		}
		if secret != "" && strings.Contains(string(f.Content), secret) {
			mode &= 0o700
		}
		path := filepath.Join(dir, f.Name)
		if err := os.WriteFile(path, f.Content, mode); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		if err := os.Chmod(path, mode); err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		written = append(written, map[string]string{"file": path, "install_as": f.Dest, "note": f.Note})
		if !a.jsonMode() {
			fmt.Fprintf(a.Stdout, "wrote %s\n", path)
			fmt.Fprintf(a.Stderr, "%s: install as %s. %s\n", f.Name, f.Dest, f.Note)
		}
	}
	if a.jsonMode() {
		return a.printJSON(map[string]any{"written": written, "enforced": plan.Enforced, "enforcement": plan.Enforcement, "notes": plan.Notes})
	}
	fmt.Fprintf(a.Stderr, "%s\n", plan.Enforcement)
	for _, n := range plan.Notes {
		fmt.Fprintf(a.Stderr, "note: %s\n", n)
	}
	return exitOK
}
