package cli

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/managed"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const managedUsage = `Usage: agent-tag managed generate|verify [flags]

  agent-tag managed generate --agent <kind> [flags]
  agent-tag managed verify [flags]

generate writes the administrator-owned settings file of an agent product (Claude Code's
managed-settings.json, Codex's requirements.toml and its macOS configuration profile) that installs
the attach and tool hooks, forbids the permission bypass mode and ignores user and project hooks.
verify reads the deployed files and reports managed-missing, managed-weaker and managed-drift.
Deployment stays with your MDM or configuration management: agent-tag writes files only.
Run 'agent-tag help managed generate' or 'agent-tag help managed verify' for the flags.

Example:
  agent-tag managed verify
`

// managedCmd dispatches 'agent-tag managed'.
func (a *App) managedCmd(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "generate":
			return a.managedGenerate(args[1:])
		case "verify":
			return a.managedVerify(args[1:])
		case "help", "-h", "-help", "--help":
			fmt.Fprint(a.Stdout, managedUsage)
			return exitOK
		}
	}
	if len(args) > 0 {
		a.errorf("managed: unknown subcommand %q (want generate or verify)", args[0])
	}
	fmt.Fprint(a.Stderr, managedUsage)
	return exitUsage
}

// managedOSName is the catalog name of the host operating system.
func managedOSName() string {
	name, err := managed.OSName(runtime.GOOS)
	if err != nil {
		return "linux"
	}
	return name
}

// managedGenerateJSON is 'managed generate --json'.
type managedGenerateJSON struct {
	Agent       string   `json:"agent"`
	OS          string   `json:"os"`
	Tag         string   `json:"tag"`
	Digest      string   `json:"digest"`
	DigestName  string   `json:"digest_name"`
	Signed      *signed  `json:"signed,omitempty"`
	Enforcement string   `json:"enforcement"`
	Files       []mfile  `json:"files"`
	Notes       []string `json:"notes"`
}

type signed struct {
	Key     string `json:"key"`
	Seq     int64  `json:"seq"`
	Changed bool   `json:"changed"`
}

type mfile struct {
	Name    string `json:"name"`
	Dest    string `json:"dest"`
	Role    string `json:"role"`
	Format  string `json:"format"`
	File    string `json:"file,omitempty"`
	Content string `json:"content,omitempty"`
	Note    string `json:"note,omitempty"`
}

func (a *App) managedGenerate(args []string) int {
	fs, home := a.flags("managed generate")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag managed generate --agent <kind> [--os linux|macos|windows] [--tag <id>] [--bin <path>] [--fail-closed] [--record-args] [--out <dir>] [--no-sign] [--key <ref>] [--json]\n\n"+
			"Agents: "+strings.Join(managed.Agents(catalog.Default()), ", ")+"\n\n"+
			"Writes the administrator-owned settings file of the agent (and, for Codex on macOS, the configuration\n"+
			"profile) that runs 'agent-tag attach' and 'agent-tag hook', forbids the permission bypass mode of the\n"+
			"catalog and ignores user and project hooks. Without --out it prints the files. With --out it writes them\n"+
			"below that directory in the layout of the target machine (etc/codex/requirements.toml), which is what\n"+
			"'managed verify --root' reads. It records the SHA-256 of the settings file in your signed allow-list (kind\n"+
			"managed): 'agent-tag publish' carries it to the machines that verify. Deployment is yours: agent-tag writes files only.\n\nFlags:\n")
		a.endUsage(fs)
	}
	agent := fs.String("agent", "", "the agent: claude-code or codex (required)")
	osName := fs.String("os", managedOSName(), "target operating system: linux, macos or windows")
	ref := fs.String("tag", "", "tag id to attach (default: the only tag in the state directory)")
	bin := fs.String("bin", "", "absolute path of agent-tag on the target machines (default: this executable)")
	failClosed := fs.Bool("fail-closed", false, "make attach fail with status 2 and add the same attach to the prompt event, which can block")
	recordArgs := fs.Bool("record-args", false, "make the tool hooks record the arguments of every tool call in clear (default: a SHA-256 digest and a short summary)")
	out := fs.String("out", "", "write the files below this directory instead of printing them")
	noSign := fs.Bool("no-sign", false, "do not record the digest of the settings file in the signed allow-list ('managed verify' then cannot report drift)")
	keyRef := fs.String("key", "", "owner key id, fingerprint or key file that signs the digest (default: the only key in the store)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *agent == "" {
		fs.Usage()
		return exitUsage
	}
	osCat, err := managed.OSName(*osName)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	cat := catalog.Default()
	if ag := cat.Kind(*agent); ag == nil || len(ag.Managed) == 0 {
		a.failf("one of "+strings.Join(managed.Agents(cat), ", ")+"; 'agent-tag integrate <agent> --managed' prints the configuration of the other agents",
			"%q has no documented administrator-owned settings file", *agent)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	tagID, ok := a.managedTag(s, *ref)
	if !ok {
		return exitInvalid
	}
	iosName := osCat
	if iosName == "macos" {
		iosName = "darwin"
	}
	binPath, err := integrateBin(*bin, iosName)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	res, err := managed.Generate(cat, managed.Options{Agent: *agent, OS: osCat, TagID: tagID, Bin: binPath, FailClosed: *failClosed, RecordArgs: *recordArgs})
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if *recordArgs {
		a.errorf("note: --record-args puts the arguments of every tool call, which can hold secrets, in clear into the action log")
	}
	var sig *signed
	if !*noSign {
		priv, err := s.LoadPrivate(*keyRef)
		if err != nil {
			a.failf("pass --key, or --no-sign to skip the signed digest", "cannot sign the digest of the settings file: %v", err)
			return exitInvalid
		}
		seq, changed, err := a.signManagedDigest(s, priv, res.DigestName, res.Digest, time.Now())
		if err != nil {
			a.errorf("%v", err)
			return exitInvalid
		}
		sig = &signed{Key: tag.KeyID(priv.Public().(ed25519.PublicKey)), Seq: seq, Changed: changed}
	}
	j := managedGenerateJSON{Agent: res.Kind, OS: res.OS, Tag: tagID, Digest: res.Digest, DigestName: res.DigestName, Signed: sig,
		Enforcement: res.Enforcement, Files: []mfile{}, Notes: res.Notes}
	for _, f := range res.Files {
		m := mfile{Name: f.Name, Dest: f.Dest, Role: f.Role, Format: f.Format, Note: f.Note}
		if *out != "" {
			m.File = filepath.Join(*out, filepath.FromSlash(f.Rel))
			if err := writeManagedFile(m.File, f.Content); err != nil {
				a.errorf("%v", err)
				return exitInvalid
			}
		} else {
			m.Content = string(f.Content)
		}
		j.Files = append(j.Files, m)
	}
	if *asJSON {
		return a.printJSON(j)
	}
	if *out == "" {
		for _, f := range j.Files {
			fmt.Fprintf(a.Stdout, "== %s\n%s", f.Dest, f.Content)
			if !strings.HasSuffix(f.Content, "\n") {
				fmt.Fprintln(a.Stdout)
			}
			fmt.Fprintf(a.Stdout, "install: %s\n\n", f.Note)
		}
	} else {
		for _, f := range j.Files {
			fmt.Fprintf(a.Stdout, "wrote %s\n", f.File)
			fmt.Fprintf(a.Stderr, "%s: %s\n", f.Name, f.Note)
		}
	}
	st := a.outStyle()
	if sig != nil {
		verb := "recorded in"
		if !sig.Changed {
			verb = "already in"
		}
		fmt.Fprintf(a.Stdout, "digest %s %s the allow-list of key %s, seq %d; 'agent-tag publish' makes it part of your registry\n", res.Digest, verb, sig.Key, sig.Seq)
	} else {
		fmt.Fprintf(a.Stderr, "note: not signed: 'managed verify' cannot tell that a file changed, only that it lacks an entry\n")
	}
	fmt.Fprintf(a.Stderr, "%s: what this enforces\n%s\n", st.bold(res.Agent), res.Enforcement)
	for _, n := range res.Notes {
		fmt.Fprintf(a.Stderr, "note: %s\n", n)
	}
	return exitOK
}

// writeManagedFile writes a generated file, creating its directories.
func writeManagedFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // an administrator's staging directory, read by the deployment tool
		return err
	}
	return os.WriteFile(path, data, 0o644) //nolint:gosec // a settings file the agent product must be able to read once deployed
}

// managedTag returns the tag id to attach: --tag, or the only tag of the
// store.
func (a *App) managedTag(s *store.Store, ref string) (string, bool) {
	if ref != "" {
		if !tag.IsID(ref) {
			a.errorf("--tag must be a tag id (agt2_...), not %q", ref)
			return "", false
		}
		return ref, true
	}
	tags, err := s.Tags()
	if err != nil {
		a.errorf("%v", err)
		return "", false
	}
	switch len(tags) {
	case 0:
		a.failf("agent-tag issue ... first, or pass --tag", "there is no tag in the state directory to attach")
		return "", false
	case 1:
		return tags[0].ID, true
	}
	ids := make([]string, 0, len(tags))
	for _, t := range tags {
		ids = append(ids, t.ID)
	}
	a.failf("pass --tag <id>", "the state directory has %d tags (%s): which one should the agents attach?", len(tags), strings.Join(ids, ", "))
	return "", false
}

// signManagedDigest records the digest of a settings file in the key's
// allow-list as the entry of kind managed with the name: it replaces an
// earlier digest of the same name and signs the list as the next seq. It
// reports the seq and whether the list changed.
func (a *App) signManagedDigest(s *store.Store, priv ed25519.PrivateKey, name, hash string, now time.Time) (int64, bool, error) {
	pub := priv.Public().(ed25519.PublicKey)
	kid := tag.KeyID(pub)
	trust := tag.TrustSet{}
	if err := trust.Add(pub); err != nil {
		return 0, false, err
	}
	l, err := s.LoadAllowList(kid, trust)
	if err != nil {
		return 0, false, err
	}
	kept := make([]tag.Allowed, 0, len(l.Allowed)+1)
	for _, e := range l.Allowed {
		if e.Kind == tag.AllowManaged && e.Name == name {
			if e.Hash == hash {
				return l.Seq, false, nil
			}
			continue
		}
		kept = append(kept, e)
	}
	l.Allowed = append(kept, tag.Allowed{Kind: tag.AllowManaged, Name: name, Hash: hash, At: now.Unix(), Note: "agent-tag managed generate"})
	l.Seq++
	l.IssuedAt, l.Updated = now.Unix(), now.Unix()
	token, err := tag.SignAllowList(priv, *l)
	if err != nil {
		return 0, false, err
	}
	if err := s.SaveAllowList(kid, token, l.Seq); err != nil {
		return 0, false, err
	}
	return l.Seq, true, nil
}

// managedDigests returns the digests of the verified allow-lists of trusted
// keys: kind managed, with a hash.
func managedDigests(res *store.AllowListResult) []managed.SignedDigest {
	var out []managed.SignedDigest
	for _, l := range res.Lists {
		for _, e := range l.Allowed {
			if e.Kind == tag.AllowManaged && e.Hash != "" {
				out = append(out, managed.SignedDigest{Name: e.Name, Hash: e.Hash, Signer: tag.ShortKeyID(l.KID), Seq: l.Seq})
			}
		}
	}
	return out
}

// installedKinds returns the catalog kinds of the agent products that are
// installed here: a program on PATH or the agent's directory in the user's
// home, as doctor finds them.
func installedKinds(lookPath func(string) (string, error), userHome string) map[string]bool {
	out := map[string]bool{}
	for _, ag := range hookAgents {
		for _, b := range ag.bins {
			if _, err := lookPath(b); err == nil {
				out[ag.name] = true
			}
		}
		if userHome != "" {
			if fi, err := os.Stat(filepath.Join(userHome, ag.dir)); err == nil && fi.IsDir() {
				out[ag.name] = true
			}
		}
	}
	return out
}

// managedState reads the managed files of this machine (or of the test's
// root) for the agents that are installed, with the digests of the trusted
// allow-lists. It never fails: what cannot be read is a note.
func (a *App) managedState(s *store.Store, now time.Time, lookPath func(string) (string, error), userHome string, extra ...string) *managed.Report {
	var digests []managed.SignedDigest
	if res, err := a.allowLists(s, nil, now); err == nil {
		digests = managedDigests(res)
	}
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	installed := installedKinds(lookPath, userHome)
	for _, k := range extra {
		installed[k] = true
	}
	rep, err := managed.Verify(managed.VerifyOptions{Cat: catalog.Default(), OS: managedOSName(), Root: a.managedRoot, Installed: installed, Digests: digests})
	if err != nil {
		return &managed.Report{OS: managedOSName()}
	}
	return rep
}

// managedVerifyJSON is 'managed verify --json'.
type managedVerifyJSON struct {
	*managed.Report
	OK       bool     `json:"ok"`
	Status   string   `json:"status"`
	Refused  []string `json:"refused,omitempty"`
	Problems []string `json:"problems,omitempty"`
}

func (a *App) managedVerify(args []string) int {
	fs, home := a.flags("managed verify")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag managed verify [--root <dir>] [--os linux|macos|windows] [--agent <kind>]... [--allow-list <file>]... [--json]\n\n"+
			"Reads the deployed managed settings of the agents (Claude Code's managed-settings.json, Codex's requirements.toml\n"+
			"or the preferences of its installed profile) and reports for each: ok, managed-missing (no file), managed-weaker\n"+
			"(a hook is gone, the bypass mode is allowed, user and project hooks run) or managed-drift (the file is not the one\n"+
			"you signed). The signed digests come from the allow-lists of the keys this machine trusts, the registries it pulled\n"+
			"and --allow-list; a list signed by a key it does not trust is refused. Without --agent it checks the agents that\n"+
			"are installed here, that have a managed file below the root or that a signed digest names. Exit 1 when anything is not ok.\n\nFlags:\n")
		a.endUsage(fs)
	}
	root := fs.String("root", "", "read the files below this directory, in the layout 'managed generate --out' writes (default: the real file system)")
	osName := fs.String("os", managedOSName(), "whose paths to read: linux, macos or windows")
	var agents repeated
	fs.Var(&agents, "agent", "check only this agent (claude-code or codex; repeatable). An agent named here that has no managed file is managed-missing")
	var allowFiles multi
	fs.Var(&allowFiles, "allow-list", "a signed allow-list file whose managed digests to use (repeatable); one signed by a key this machine does not trust is refused")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		fs.Usage()
		return exitUsage
	}
	osCat, err := managed.OSName(*osName)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	now := time.Now()
	lists, err := a.allowLists(s, allowFiles, now)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	var refused, problems []string
	for _, f := range allowFiles {
		if slices.Contains(lists.Untrusted, f) {
			refused = append(refused, f+" is signed by a key this machine does not trust: its digests are refused")
		}
	}
	for _, p := range lists.Problems {
		for _, f := range allowFiles {
			if strings.HasPrefix(p, f+":") {
				refused = append(refused, p)
			}
		}
	}
	opt := managed.VerifyOptions{Cat: catalog.Default(), OS: osCat, Root: *root, Agents: agents, Digests: managedDigests(lists)}
	if *root == "" {
		userHome, _ := os.UserHomeDir()
		opt.Installed = installedKinds(exec.LookPath, userHome)
	}
	rep, err := managed.Verify(opt)
	if err != nil {
		a.errorf("%v", err)
		return exitUsage
	}
	if len(rep.Items) == 0 {
		problems = append(problems, "nothing to verify: no agent with managed settings is installed here, no managed file is below the root and no signed digest names one (pass --agent to require one)")
	}
	okAll := rep.OK() && len(refused) == 0
	if *asJSON {
		out := managedVerifyJSON{Report: rep, OK: okAll, Status: rep.Worst(), Refused: refused, Problems: problems}
		if code := a.printJSON(out); code != exitOK {
			return code
		}
	} else {
		a.writeManagedReport(rep, refused, problems)
	}
	if !okAll {
		return exitInvalid
	}
	return exitOK
}

func (a *App) writeManagedReport(rep *managed.Report, refused, problems []string) {
	st := a.outStyle()
	where := rep.OS
	if rep.Root != "" {
		where += ", root " + rep.Root
	}
	fmt.Fprintf(a.Stdout, "%s (%s)\n", st.bold("Managed settings"), where)
	rows := make([][]string, 0, len(rep.Items))
	for _, i := range rep.Items {
		status := i.Status
		if i.OK() {
			status = st.green(status)
		} else {
			status = st.red(status)
		}
		rows = append(rows, []string{i.Kind, status, i.Path, i.Digest})
	}
	if len(rows) > 0 {
		writeTable(a.Stdout, st, []column{{Title: "AGENT"}, {Title: "STATUS"}, {Title: "FILE"}, {Title: "DIGEST"}}, rows)
	}
	for _, i := range rep.Items {
		for _, p := range i.Problems {
			fmt.Fprintf(a.Stdout, "  %s: %s\n", i.Kind, p)
		}
	}
	for _, r := range refused {
		fmt.Fprintf(a.Stdout, "  %s %s\n", st.red("refused"), r)
	}
	for _, p := range problems {
		fmt.Fprintf(a.Stdout, "  %s\n", p)
	}
}

// runningKinds returns the catalog kinds of the agents in a report's agent
// rows.
func runningKinds(cat *catalog.Catalog, rows []reconcile.Row) []string {
	var out []string
	for i := range rows {
		if rows[i].Role != reconcile.RoleAgent || rows[i].CatalogAgent == "" {
			continue
		}
		for j := range cat.Agents {
			if cat.Agents[j].Name == rows[i].CatalogAgent && !slices.Contains(out, cat.Agents[j].Kind) {
				out = append(out, cat.Agents[j].Kind)
			}
		}
	}
	return out
}

// scanManaged is the managed settings section of 'scan --inventory': the
// agents whose configuration was found or that run now.
func (a *App) scanManaged(t *tracker, rep *reconcile.Report, invAgents []string) *managed.Report {
	userHome, _ := os.UserHomeDir()
	extra := append(slices.Clone(invAgents), runningKinds(t.cat, rep.Processes)...)
	m := a.managedState(t.store, time.Now(), nil, userHome, extra...)
	if len(m.Items) == 0 {
		return nil
	}
	return m
}

// writeScanManaged prints the managed settings section of the scan.
func writeScanManaged(w io.Writer, st style, rep *managed.Report) {
	fmt.Fprintf(w, "\n%s\n", st.bold("Managed settings"))
	for _, i := range rep.Items {
		status := st.green(i.Status)
		if !i.OK() {
			status = st.red(i.Status)
		}
		fmt.Fprintf(w, "  %s  %s  %s\n", status, i.Kind, i.Path)
		for _, p := range i.Problems {
			fmt.Fprintf(w, "      %s\n", p)
		}
	}
}

// managedWatch alerts, once per agent for the life of a watch, when an agent
// that has an administrator settings file is running here with neither an
// attach hook nor a managed file: its sessions run untagged and nothing
// installed would change that.
type managedWatch struct {
	a        *App
	cat      *catalog.Catalog
	userHome string
	alerted  map[string]bool
}

func (a *App) newManagedWatch(cat *catalog.Catalog) *managedWatch {
	userHome, _ := os.UserHomeDir()
	return &managedWatch{a: a, cat: cat, userHome: userHome, alerted: map[string]bool{}}
}

// check looks at the agents of a scan.
func (m *managedWatch) check(rows []reconcile.Row) {
	for _, kind := range runningKinds(m.cat, rows) {
		if m.alerted[kind] || m.cat.Kind(kind) == nil || len(m.cat.Kind(kind).Managed) == 0 {
			continue
		}
		if _, hooked := attachHooked(m.userHome, kind); hooked {
			continue
		}
		rep, err := managed.Verify(managed.VerifyOptions{Cat: m.cat, OS: managedOSName(), Root: m.a.managedRoot, Agents: []string{kind}})
		if err != nil || len(rep.Items) == 0 || rep.Items[0].Status != managed.StatusMissing {
			continue // a managed file is there: 'managed verify' and doctor judge it
		}
		m.alerted[kind] = true
		m.a.errorf("note: %s runs here, and nothing hooks it: no attach hook in its settings and no managed settings file (%s), so its sessions run untagged. "+
			"Run 'agent-tag managed generate --agent %s' and deploy the file, or 'agent-tag integrate %s --tag <id>'. This is said once per agent while watch runs.",
			m.cat.Kind(kind).Name, rep.Items[0].Path, kind, kind)
	}
}
