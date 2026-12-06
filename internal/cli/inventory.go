package cli

import (
	"flag"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/registry"
	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/store"
)

// invFlags are the flags every inventory command shares.
type invFlags struct {
	project  *string
	allUsers *bool
	agents   repeated
	path     *string
	allow    multi
	catalog  *string
	// cat overrides the catalog (scan and report use theirs).
	cat *catalog.Catalog
	// cwdDefault makes the current directory the project when none is named.
	cwdDefault bool
}

func addInventoryFlags(fs *flag.FlagSet, cwdDefault bool, withCatalog bool) *invFlags {
	f := &invFlags{cwdDefault: cwdDefault}
	usage := "project directory whose own MCP, hook, skill and rules files are read (\"none\" reads no project)"
	if cwdDefault {
		usage += "; default: the current directory, unless it is your home directory"
	}
	f.project = fs.String("project", "", usage)
	f.allUsers = fs.Bool("all-users", false, "read the files of every account on this machine, not only yours (needs administrator rights to see other accounts' files)")
	fs.Var(&f.agents, "agent", "only this agent, by catalog kind (repeatable; see 'agent-tag catalog')")
	f.path = fs.String("path", "", "PATH a server's command is looked up in (default: this process's PATH)")
	fs.Var(&f.allow, "allow-list", "also apply this allow-list file (repeatable); its signing key must be one you trust")
	if withCatalog {
		f.catalog = fs.String("catalog", "", "agent catalog file (default: the built-in catalog, catalog/agents.json)")
	}
	return f
}

// inventoryOptions turns the flags into collector options.
func (a *App) inventoryOptions(f *invFlags) (inventory.Options, bool) {
	opt := inventory.Options{Catalog: catalog.Default(), OS: inventory.HostOS(), Path: *f.path, Agents: f.agents}
	if opt.Path == "" {
		opt.Path = os.Getenv("PATH")
	}
	if f.cat != nil {
		opt.Catalog = f.cat
	} else if f.catalog != nil && *f.catalog != "" {
		cat, err := catalog.Load(*f.catalog)
		if err != nil {
			a.errorf("%v", err)
			return opt, false
		}
		opt.Catalog = cat
	}
	for _, k := range f.agents {
		if opt.Catalog.Kind(k) == nil {
			a.failf("'agent-tag catalog' lists the kinds", "--agent %s: no such agent in the catalog", k)
			return opt, false
		}
	}
	homes, err := userHomes(opt.OS, *f.allUsers)
	if err != nil {
		a.errorf("%v", err)
		return opt, false
	}
	opt.Homes = homes
	p := *f.project
	if p == "" && f.cwdDefault {
		p = defaultProject()
	}
	switch p {
	case "none", "":
	default:
		abs, err := filepath.Abs(p)
		if err != nil {
			a.errorf("--project: %v", err)
			return opt, false
		}
		if fi, err := os.Stat(abs); err != nil || !fi.IsDir() {
			a.failf("name an existing directory", "--project %s: not a directory", p)
			return opt, false
		}
		opt.Project = abs
	}
	return opt, true
}

// defaultProject is the project the inventory command reads when none is
// named: the current directory, unless that is an account's home directory
// (its files are the user's, not a project's).
func defaultProject() string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	if home, err := os.UserHomeDir(); err == nil && sameDir(home, wd) {
		return ""
	}
	return wd
}

func sameDir(a, b string) bool {
	ai, err1 := os.Stat(a)
	bi, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(ai, bi)
}

// userHomes returns the accounts to read: this one, or with all every home
// directory the operating system keeps accounts in.
func userHomes(goos string, all bool) ([]inventory.Home, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("cannot find your home directory: %w", err)
	}
	name := filepath.Base(home)
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
		if i := strings.LastIndexAny(name, `\`); i >= 0 {
			name = name[i+1:]
		}
	}
	homes := []inventory.Home{{User: name, Dir: home}}
	if !all {
		return homes, nil
	}
	var roots []string
	switch goos {
	case "macos":
		roots = []string{"/Users"}
	case "windows":
		roots = []string{filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")}
	default:
		roots = []string{"/home"}
		if _, err := os.Stat("/root"); err == nil {
			homes = append(homes, inventory.Home{User: "root", Dir: "/root"})
		}
	}
	skip := map[string]bool{"shared": true, "guest": true, "public": true, "default": true, "default user": true, "all users": true, "defaultuser0": true}
	for _, r := range roots {
		entries, err := os.ReadDir(r)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !e.IsDir() || skip[strings.ToLower(e.Name())] || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			homes = append(homes, inventory.Home{User: e.Name(), Dir: filepath.Join(r, e.Name())})
		}
	}
	// Each account once, this one under its own name.
	seen := map[string]bool{}
	var out []inventory.Home
	for _, h := range homes {
		if k := filepath.Clean(h.Dir); !seen[k] {
			seen[k] = true
			out = append(out, h)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].User < out[j].User })
	return out, nil
}

// allowLists returns the allow-lists that apply on this machine: those of the
// store, of the pulled registries and of --allow-list files, whose signing key
// is trusted. now is the time the registry caches are read at.
func (a *App) allowLists(s *store.Store, files []string, now time.Time) (*store.AllowListResult, error) {
	roots, err := loadRoots(s, nil)
	if err != nil {
		return nil, err
	}
	regs, err := registry.Load(roots.caches(), registry.LoadOptions{Base: roots.base, Orgs: roots.orgs, Now: now, Lenient: true})
	if err != nil {
		return nil, err
	}
	var more []store.AllowListSource
	shorts := make([]string, 0, len(regs.Indexes))
	for k := range regs.Indexes {
		shorts = append(shorts, k)
	}
	sort.Strings(shorts)
	for _, k := range shorts {
		r := regs.Indexes[k]
		if r.Expired(now) {
			continue
		}
		if al := r.AllowList(); al != "" {
			more = append(more, store.AllowListSource{Name: "allow-list of the registry " + r.Source, Token: al})
		}
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, fmt.Errorf("--allow-list: %w", err)
		}
		more = append(more, store.AllowListSource{Name: f, Token: string(data)})
	}
	return s.AllowLists(regs.Trust, more...)
}

// inventoryRun is one reading of the machine's agent configuration with its
// findings.
type inventoryRun struct {
	inv      *inventory.Inventory
	summary  *inventory.Summary
	findings []inventory.Finding
	allow    *store.AllowListResult
}

func (a *App) runInventory(s *store.Store, f *invFlags, now time.Time) (*inventoryRun, bool) {
	opt, ok := a.inventoryOptions(f)
	if !ok {
		return nil, false
	}
	opt.Now = now
	allow, err := a.allowLists(s, f.allow, now)
	if err != nil {
		a.errorf("%v", err)
		return nil, false
	}
	run := &inventoryRun{inv: inventory.Collect(opt), allow: allow}
	run.findings = inventory.Evaluate(run.inv, allow.Lists)
	run.summary = inventory.Summarize(run.inv, run.findings, allow.Lists, len(allow.Untrusted))
	for _, p := range allow.Problems {
		run.inv.Problems = append(run.inv.Problems, "allow-list: "+p)
	}
	run.summary.Problems = run.inv.Problems
	return run, true
}

// inventoryOutput is 'inventory --json': the inventory with its summary.
type inventoryOutput struct {
	*inventory.Inventory
	Summary *inventory.Summary `json:"summary"`
}

func (a *App) inventoryCmd(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "baseline":
			return a.inventoryBaseline(args[1:])
		case "diff":
			return a.inventoryDiff(args[1:])
		}
	}
	fs, home := a.flags("inventory")
	f := addInventoryFlags(fs, true, true)
	asJSON := a.jsonFlag(fs)
	fail := fs.Bool("fail", false, "exit 1 when an artifact is not allow-listed")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.failf("'agent-tag inventory baseline' and 'inventory diff' are the subcommands", "inventory takes no arguments")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	run, ok := a.runInventory(s, f, time.Now())
	if !ok {
		return exitInvalid
	}
	if *asJSON {
		if code := a.printJSON(inventoryOutput{run.inv, run.summary}); code != exitOK {
			return code
		}
	} else {
		a.writeInventory(run)
	}
	if *fail && len(run.findings) > 0 {
		return exitInvalid
	}
	return exitOK
}

// baselinePath is where 'inventory baseline' writes by default.
func baselinePath(s *store.Store) string { return filepath.Join(s.Root, "inventory", "baseline.json") }

func (a *App) inventoryBaseline(args []string) int {
	fs, home := a.flags("inventory baseline")
	f := addInventoryFlags(fs, true, true)
	file := fs.String("file", "", "write the baseline to this file (default: inventory/baseline.json in the state directory)")
	asJSON := a.jsonFlag(fs)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("inventory baseline takes no arguments")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	opt, ok := a.inventoryOptions(f)
	if !ok {
		return exitInvalid
	}
	inv := inventory.Collect(opt)
	path := *file
	if path == "" {
		path = baselinePath(s)
	}
	var buf strings.Builder
	if err := inv.WriteJSON(&buf); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	if err := safefile.Write(path, []byte(buf.String()), 0o600); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	c := inv.Counts()
	if *asJSON {
		return a.printJSON(map[string]any{"file": path, "time": inv.Time, "counts": c, "project": inv.Project})
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s the baseline to %s\n\n", st.green("wrote"), path)
	writeFields(a.Stdout, st, "  ", []field{
		{"artifacts", fmt.Sprintf("%d (%d MCP servers, %d skills, %d hooks, %d rules files)", c.Total(), c.MCP, c.Skills, c.Hooks, c.Rules)},
		{"project", orNone(inv.Project, "none")},
	})
	for _, p := range inv.Problems {
		a.errorf("note: %s", p)
	}
	return exitOK
}

// diffOutput is 'inventory diff --json'.
type diffOutput struct {
	*inventory.Diff
	Findings []inventory.Finding `json:"findings"`
	Problems []string            `json:"problems,omitempty"`
}

func (a *App) inventoryDiff(args []string) int {
	fs, home := a.flags("inventory diff")
	f := addInventoryFlags(fs, true, true)
	file := fs.String("file", "", "compare with this baseline (default: inventory/baseline.json in the state directory)")
	asJSON := a.jsonFlag(fs)
	fail := fs.Bool("fail", false, "exit 1 when anything is new, changed or removed")
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("inventory diff takes no arguments")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}
	path := *file
	if path == "" {
		path = baselinePath(s)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		a.failf("take one with 'agent-tag inventory baseline'", "cannot read the baseline: %v", err)
		return exitInvalid
	}
	base, err := inventory.ParseInventory(data)
	if err != nil {
		a.errorf("%s: %v", path, err)
		return exitInvalid
	}
	run, ok := a.runInventory(s, f, time.Now())
	if !ok {
		return exitInvalid
	}
	d := inventory.Compare(base, run.inv)
	// A finding is about something that is new or changed; the rest of the
	// findings are in 'inventory'.
	touched := map[string]bool{}
	for _, c := range d.Changes {
		if c.Change != inventory.ChangeRemoved {
			touched[c.Artifact.Kind+"\x00"+c.Artifact.Hash] = true
		}
	}
	var findings []inventory.Finding
	for _, fi := range run.findings {
		if touched[fi.Kind+"\x00"+fi.Hash] {
			findings = append(findings, fi)
		}
	}
	if *asJSON {
		if findings == nil {
			findings = []inventory.Finding{}
		}
		if code := a.printJSON(diffOutput{d, findings, run.inv.Problems}); code != exitOK {
			return code
		}
	} else {
		a.writeDiff(d, findings, run.inv.Problems, path)
	}
	if *fail && len(d.Changes) > 0 {
		return exitInvalid
	}
	return exitOK
}
