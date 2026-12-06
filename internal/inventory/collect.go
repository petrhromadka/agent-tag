package inventory

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
)

// Home is an account whose user-scope files are read.
type Home struct {
	// User is the account name.
	User string
	// Dir is its home directory.
	Dir string
}

// Options select what Collect reads.
type Options struct {
	// Catalog says where each agent keeps its configuration (default: the
	// built-in catalog).
	Catalog *catalog.Catalog
	// OS is "linux", "macos" or "windows" (default: this machine's).
	OS string
	// Homes are the accounts to read (default: none, so no user-scope file
	// is read).
	Homes []Home
	// Project is a project directory whose project-scope files are read; ""
	// reads none.
	Project string
	// Path is the PATH a server's command is looked up in, as the agent's
	// own environment would have it (default: this process's PATH).
	Path string
	// Env returns an environment variable, for %VAR% in managed paths
	// (default: os.Getenv).
	Env func(string) string
	// Device and Now are recorded in the result (default: the host name and
	// the time of the call).
	Device string
	Now    time.Time
	// Agents limits the agents read, by catalog kind; empty reads all.
	Agents []string
	// Scopes limits the files read to these scopes (ScopeUser, ScopeProject,
	// ScopeManaged); empty reads all.
	Scopes []string
}

// HostOS returns this machine's operating system in the catalog's words.
func HostOS() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

type collector struct {
	opt      Options
	inv      *Inventory
	home     Home // the account being read
	agent    *catalog.Agent
	exeCache map[string]exeFacts
	seen     map[string]bool // files read, per agent and kind
	found    map[string]bool // agents with a configuration file
}

type exeFacts struct {
	hash string
	err  error
}

func (c *collector) problem(format string, args ...any) {
	c.inv.Problems = append(c.inv.Problems, fmt.Sprintf(format, args...))
}

// Collect reads the configuration of every agent in the catalog and returns
// what it holds. A file that cannot be read or understood is a Problem, not
// an error: the rest of the inventory is still worth having.
func Collect(opt Options) *Inventory {
	if opt.Catalog == nil {
		opt.Catalog = catalog.Default()
	}
	if opt.OS == "" {
		opt.OS = HostOS()
	}
	if opt.Env == nil {
		opt.Env = os.Getenv
	}
	if opt.Now.IsZero() {
		opt.Now = time.Now()
	}
	if opt.Device == "" {
		opt.Device, _ = os.Hostname()
	}
	inv := &Inventory{V: SchemaVersion, Time: opt.Now.UTC(), Device: opt.Device, OS: opt.OS, Users: []string{}, Agents: []string{}, Artifacts: []Artifact{}}
	if opt.Project != "" {
		if abs, err := filepath.Abs(opt.Project); err == nil {
			opt.Project = abs
		}
		inv.Project = opt.Project
	}
	for _, h := range opt.Homes {
		inv.Users = append(inv.Users, h.User)
	}
	c := &collector{opt: opt, inv: inv, exeCache: map[string]exeFacts{}, seen: map[string]bool{}, found: map[string]bool{}}
	want := map[string]bool{}
	for _, k := range opt.Agents {
		want[k] = true
	}
	for i := range opt.Catalog.Agents {
		a := &opt.Catalog.Agents[i]
		if len(a.Config) == 0 || (len(want) > 0 && !want[a.Kind]) {
			continue
		}
		c.agent = a
		c.readAgent()
	}
	c.readModels()
	for kind := range c.found {
		inv.Agents = append(inv.Agents, kind)
	}
	sort.Strings(inv.Agents)
	sortArtifacts(inv.Artifacts)
	c.markAttach()
	sort.Strings(inv.Problems)
	inv.Problems = dedupe(inv.Problems)
	return inv
}

func dedupe(in []string) []string {
	var out []string
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

var winVar = regexp.MustCompile(`%([A-Za-z_][A-Za-z0-9_]*)%`)

// expand resolves "~" and "%VAR%" in a catalog path for an account.
func (c *collector) expand(path string, home string) (string, bool) {
	if rest, ok := strings.CutPrefix(path, "~"); ok && (rest == "" || rest[0] == '/' || rest[0] == '\\') {
		if home == "" {
			return "", false
		}
		path = home + rest
	}
	ok := true
	path = winVar.ReplaceAllStringFunc(path, func(m string) string {
		v := c.opt.Env(strings.Trim(m, "%"))
		if v == "" {
			ok = false
		}
		return v
	})
	return path, ok
}

// readAgent reads every configuration location of the current agent.
func (c *collector) readAgent() {
	a := c.agent
	for _, cfg := range a.Config {
		if cfg.OS != "" && cfg.OS != c.opt.OS {
			continue
		}
		if len(c.opt.Scopes) > 0 && !slices.Contains(c.opt.Scopes, cfg.Scope) {
			continue
		}
		userHome := strings.HasPrefix(cfg.Path, "~")
		switch {
		case cfg.Scope == catalog.ScopeProject && c.opt.Project == "":
			continue
		case cfg.Scope == catalog.ScopeProject && !userHome:
			c.readConfig(cfg, filepath.Join(c.opt.Project, filepath.FromSlash(cfg.Path)), Home{})
		case userHome:
			for _, h := range c.opt.Homes {
				p, ok := c.expand(cfg.Path, h.Dir)
				if ok {
					c.readConfig(cfg, filepath.FromSlash(p), h)
				}
			}
		default:
			if p, ok := c.expand(cfg.Path, ""); ok {
				c.readConfig(cfg, filepath.FromSlash(p), Home{})
			}
		}
	}
}

// display returns how a source path is shown.
func (c *collector) display(cfg catalog.Config, path string, h Home) string {
	switch {
	case strings.HasPrefix(cfg.Path, "~") && h.Dir != "":
		if rel, err := filepath.Rel(h.Dir, path); err == nil && !strings.HasPrefix(rel, "..") {
			return "~/" + filepath.ToSlash(rel)
		}
	case cfg.Scope == catalog.ScopeProject:
		if rel, err := filepath.Rel(c.opt.Project, path); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(path)
}

func (c *collector) base(cfg catalog.Config, path string, h Home) Artifact {
	a := Artifact{Agent: c.agent.Kind, Scope: cfg.Scope, Source: c.display(cfg, path, h)}
	if len(c.opt.Homes) > 1 && strings.HasPrefix(cfg.Path, "~") {
		a.User = h.User
	}
	return a
}

// globs expands a path whose last elements hold "*" (and "**" for any
// directory depth), below its fixed prefix.
func globs(path string) ([]string, error) {
	if !strings.Contains(path, "*") {
		return []string{path}, nil
	}
	slash := filepath.ToSlash(path)
	idx := strings.Index(slash, "*")
	cut := strings.LastIndex(slash[:idx], "/")
	root, pat := slash[:cut+1], slash[cut+1:]
	if root == "" {
		root = "."
	}
	var out []string
	if !strings.Contains(pat, "**") {
		m, err := filepath.Glob(filepath.FromSlash(slash))
		if err != nil {
			return nil, err
		}
		sort.Strings(m)
		return m, nil
	}
	// pat is "**/<file pattern>": every matching file below root.
	filePat := pat[strings.LastIndex(pat, "/")+1:]
	err := filepath.WalkDir(filepath.FromSlash(root), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == filepath.FromSlash(root) {
				return err
			}
			return nil
		}
		if d.IsDir() {
			if d.Name() == ".git" || d.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if ok, _ := filepath.Match(filePat, d.Name()); ok {
			out = append(out, p)
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}

func (c *collector) readConfig(cfg catalog.Config, path string, h Home) {
	c.home = h
	paths, err := globs(path)
	if err != nil {
		c.problem("%s: %v", c.display(cfg, path, h), err)
		return
	}
	for _, p := range paths {
		switch cfg.Kind {
		case catalog.ConfigMCP, catalog.ConfigHooks:
			c.readStructured(cfg, p, h)
		case catalog.ConfigSkills:
			c.readSkills(cfg, p, h)
		case catalog.ConfigRules:
			c.readRules(cfg, p, h)
		}
	}
}

// readLimited reads a file up to max bytes. A missing file is not an error.
func readLimited(path string, limit int64) (data []byte, exists bool, err error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, true, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, true, err
	}
	if fi.IsDir() {
		return nil, false, nil
	}
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(data)) > limit {
		err = fmt.Errorf("larger than %d MiB", limit>>20)
	}
	return data, true, err
}

// readStructured reads an MCP server or hook definition from a JSON, JSONC or
// TOML file.
func (c *collector) readStructured(cfg catalog.Config, path string, h Home) {
	shown := c.display(cfg, path, h)
	data, exists, err := readLimited(path, maxConfigFile)
	if !exists {
		return
	}
	c.found[c.agent.Kind] = true
	if err != nil {
		c.problem("%s: %v", shown, err)
		return
	}
	var doc any
	switch cfg.Format {
	case "toml":
		doc, err = parseTOML(data)
	case "jsonc":
		doc, err = parseJSONC(data)
	default:
		doc, err = parseJSON(data)
	}
	if err != nil {
		c.problem("%s: %v", shown, err)
		return
	}
	var keyPath []string
	for _, k := range strings.Split(cfg.Key, ".") {
		if k == "{project}" {
			k = c.opt.Project
		}
		keyPath = append(keyPath, k)
	}
	v, ok := lookup(doc, keyPath)
	if !ok {
		return
	}
	base := c.base(cfg, path, h)
	dir := h.Dir
	if cfg.Scope == catalog.ScopeProject {
		dir = c.opt.Project
	}
	switch cfg.Kind {
	case catalog.ConfigMCP:
		m, ok := v.(map[string]any)
		if !ok {
			c.problem("%s: %s %v", shown, cfg.Key, errNotObject)
			return
		}
		for _, name := range sortedKeys(m) {
			if a, ok := c.mcpEntry(base, name, m[name], dir); ok {
				c.inv.Artifacts = append(c.inv.Artifacts, a)
			}
		}
	case catalog.ConfigHooks:
		c.inv.Artifacts = append(c.inv.Artifacts, c.hookEntries(base, v, cfg.Schema == catalog.SchemaHooksNested)...)
	}
}

// readSkills lists the skills in a directory: each subdirectory that holds a
// SKILL.md.
func (c *collector) readSkills(cfg catalog.Config, dir string, h Home) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	shown := c.display(cfg, dir, h)
	c.found[c.agent.Kind] = true
	if err != nil {
		c.problem("%s: %v", shown, err)
		return
	}
	for _, e := range entries {
		skill := filepath.Join(dir, e.Name())
		fi, err := os.Stat(skill) // a symlinked skill directory is a skill
		if err != nil || !fi.IsDir() {
			continue
		}
		if _, err := os.Stat(filepath.Join(skill, "SKILL.md")); err != nil {
			continue
		}
		a := c.base(cfg, dir, h)
		a.Kind, a.Name = KindSkill, e.Name()
		hash, files, note, parts, err := treeHash(skill)
		if err != nil {
			c.problem("%s/%s: %v", shown, e.Name(), err)
			continue
		}
		a.Hash, a.Files, a.Note, a.Parts = hash, files, note, parts
		c.inv.Artifacts = append(c.inv.Artifacts, a)
	}
}

// readRules adds a rules file.
func (c *collector) readRules(cfg catalog.Config, path string, h Home) {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return
	}
	c.found[c.agent.Kind] = true
	a := c.base(cfg, path, h)
	a.Kind, a.Name, a.Size = KindRules, a.Source, fi.Size()
	if fi.Size() > maxRulesFile {
		c.problem("%s: larger than %d MiB, not hashed", a.Source, maxRulesFile>>20)
		return
	}
	hash, err := fileSHA256(path)
	if err != nil {
		c.problem("%s: %v", a.Source, err)
		return
	}
	a.Hash = hash
	c.inv.Artifacts = append(c.inv.Artifacts, a)
}

// markAttach decides, for every project hook, whether it runs before the
// attach hook of the same agent and event, from the order the vendor
// documents (catalog hook_order). Only a project hook of an event that has an
// attach hook outside the project gets an answer.
func (c *collector) markAttach() {
	type key struct{ agent, event string }
	attach := map[key]bool{}
	for _, a := range c.inv.Artifacts {
		if a.Kind == KindHook && a.AttachHook && a.Scope != ScopeProject {
			attach[key{a.Agent, strings.ToLower(a.Event)}] = true
		}
	}
	for i := range c.inv.Artifacts {
		a := &c.inv.Artifacts[i]
		if a.Kind != KindHook || a.Scope != ScopeProject || a.AttachHook || !attach[key{a.Agent, strings.ToLower(a.Event)}] {
			continue
		}
		switch c.opt.Catalog.Kind(a.Agent).HookOrder {
		case catalog.HookProjectFirst:
			a.BeforeAttach = BeforeYes
		case catalog.HookUserFirst:
			a.BeforeAttach = BeforeNo
		case catalog.HookParallel:
			a.BeforeAttach = BeforeConcurrent
		default:
			a.BeforeAttach = BeforeUnknown
		}
	}
}
