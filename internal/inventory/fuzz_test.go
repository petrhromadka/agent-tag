package inventory

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
)

// fuzzCatalog is the built-in catalog, parsed once for every iteration.
var fuzzCatalog = catalog.Default()

// configuredAgents are the catalog agents that say where their configuration
// is, in catalog order; FuzzCollect picks one by index.
func configuredAgents() []catalog.Agent {
	var out []catalog.Agent
	for _, a := range fuzzCatalog.Agents {
		if len(a.Config) > 0 {
			out = append(out, a)
		}
	}
	return out
}

// fuzzRoot is a throwaway account: a home, a project and a PATH directory, all
// below one temporary directory. The reader is given nothing else.
type fuzzRoot struct{ root, home, project, bin string }

func newFuzzRoot(t testing.TB) fuzzRoot {
	t.Helper()
	root := t.TempDir()
	r := fuzzRoot{root: root, home: filepath.Join(root, "home"), project: filepath.Join(root, "project"), bin: filepath.Join(root, "home", "bin")}
	for _, d := range []string{r.home, r.project, r.bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r fuzzRoot) write(t testing.TB, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// snapshot lists every path below the root with its size, so that a reader
// that writes, renames or deletes anything shows.
func (r fuzzRoot) snapshot(t testing.TB) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	err := filepath.WalkDir(r.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		out[p] = fi.Size()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// place writes data to every location the agent reads (user and project
// scope, Linux): a configuration file as it is, a skills directory as one
// skill's SKILL.md, a rules glob as one matching file.
func (r fuzzRoot) place(t testing.TB, a catalog.Agent, data []byte) {
	t.Helper()
	for _, cfg := range a.Config {
		if cfg.OS != "" && cfg.OS != "linux" {
			continue
		}
		var base string
		switch {
		case strings.HasPrefix(cfg.Path, "~/"):
			base = filepath.Join(r.home, filepath.FromSlash(strings.TrimPrefix(cfg.Path, "~/")))
		case cfg.Scope == catalog.ScopeProject:
			base = filepath.Join(r.project, filepath.FromSlash(cfg.Path))
		default:
			continue
		}
		base = strings.ReplaceAll(base, "**", "x")
		base = strings.ReplaceAll(base, "*", "x")
		if cfg.Format == "dir" {
			base = filepath.Join(base, "x", "SKILL.md")
		}
		r.write(t, base, data)
	}
}

// FuzzCollect: whatever bytes an agent's configuration files hold (JSON, JSONC,
// TOML, a rules file, a skill), Collect returns without panicking, writes
// nothing below the account (a snapshot of the directory tree is the same
// before and after), and its inventory is JSON that ParseInventory reads back
// to the same inventory. The seeds are the fixture homes of every agent.
//
// Commands that name a path of the system's own pseudo file systems are
// skipped: the reader hashes the regular files a command names, and reading
// /proc or /sys is not what is under test.
func FuzzCollect(f *testing.F) {
	agents := configuredAgents()
	for i, a := range agents {
		dir := filepath.Join("testdata", "homes", a.Kind)
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || strings.Contains(filepath.ToSlash(p), "/bin/") || strings.HasSuffix(p, ".js") {
				return nil
			}
			if data, err := os.ReadFile(p); err == nil {
				f.Add(data, uint8(i))
			}
			return nil
		})
	}
	for i := range agents {
		for _, s := range []string{
			``, `{}`, `[]`, `null`, "\xef\xbb\xbf{}", `{"mcpServers":{"a":{"command":"node","args":["../../x.js"]}}}`,
			`{"mcpServers":{"a":null,"b":[],"c":{"command":1,"args":"x","env":[1]}}}`,
			`{"hooks":{"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"x"}]}]}}`,
			"[mcp_servers.a]\ncommand = \"x\"\nargs = [\"--token=ghp_0123456789abcdef\"]\n",
			"{\"mcpServers\": { // c\n \"a\": {\"url\": \"https://u:p@h/?k=v\",},},}",
			"# rules\n", "\x00\x01\x02", `{"projects":{"/x":{"mcpServers":{"a":{"command":"y"}}}}}`,
		} {
			f.Add([]byte(s), uint8(i))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, pick uint8) {
		if len(data) > 1<<16 || bytes.Contains(data, []byte("/proc")) || bytes.Contains(data, []byte("/sys")) || bytes.Contains(data, []byte("/dev")) {
			return
		}
		a := agents[int(pick)%len(agents)]
		r := newFuzzRoot(t)
		r.place(t, a, data)
		before := r.snapshot(t)
		inv := Collect(Options{Catalog: fuzzCatalog,
			OS: "linux", Homes: []Home{{User: "fuzz", Dir: r.home}}, Project: r.project, Path: r.bin,
			Env: func(string) string { return "" }, Device: "fuzz-host", Now: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC),
			Agents: []string{a.Kind}, Scopes: []string{ScopeUser, ScopeProject},
		})
		if after := r.snapshot(t); !reflect.DeepEqual(before, after) {
			t.Fatalf("Collect changed the files below the account:\nbefore %v\nafter  %v", before, after)
		}
		var buf bytes.Buffer
		if err := inv.WriteJSON(&buf); err != nil {
			t.Fatalf("WriteJSON: %v", err)
		}
		if !json.Valid(buf.Bytes()) {
			t.Fatalf("the inventory is not JSON: %q", buf.Bytes())
		}
		back, err := ParseInventory(buf.Bytes())
		if err != nil {
			t.Fatalf("ParseInventory of what WriteJSON wrote: %v", err)
		}
		var again bytes.Buffer
		if err := back.WriteJSON(&again); err != nil || !bytes.Equal(buf.Bytes(), again.Bytes()) {
			t.Fatalf("the inventory changed through a round trip (%v):\n%s\n%s", err, buf.Bytes(), again.Bytes())
		}
		for _, art := range inv.Artifacts {
			if art.Kind == "" || art.Hash == "" || !strings.HasPrefix(art.Hash, hashPrefix) {
				t.Fatalf("an artifact without a kind or hash: %+v", art)
			}
		}
	})
}

// FuzzParseConfigFormats: the JSON, JSONC and TOML readers return a value or
// an error for any bytes and never panic; JSON that is valid is read by the
// JSONC reader to the same value, so that stripping comments leaves a document
// without comments alone.
func FuzzParseConfigFormats(f *testing.F) {
	for _, s := range []string{
		``, `{}`, `[]`, `"`, `{"a":"//x","b":"/* y */"}`, "{\"a\":1, // c\n}", `{"a":[1,2,],}`, `/*`, `"\`, `{"a":"\\"}`,
		"a = 1\n[t]\nb = \"x\"\n[[u]]\nc = [1, 2]\nd = {e = 1}\n", "a = \"\"\"\nx\"\"\"\n", "a = 'x\n", "[a.b]\n[a]\nb = 1\n", "a.b.c = 1\na.b = 2\n",
		"\xef\xbb\xbf{}", `{"a":"` + strings.Repeat("\\", 9) + `"}`, strings.Repeat("[", 500), strings.Repeat(`{"a":`, 500),
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<16 {
			return
		}
		jv, jerr := parseJSON(data)
		cv, cerr := parseJSONC(data)
		if jerr == nil && cerr != nil {
			t.Fatalf("valid JSON refused as JSONC: %v", cerr)
		}
		if jerr == nil && !reflect.DeepEqual(jv, cv) {
			t.Fatalf("JSON and JSONC read the same document differently:\n%v\n%v", jv, cv)
		}
		if _, err := ParseTOML(data); err != nil && err.Error() == "" {
			t.Fatal("an error without a message")
		}
	})
}

// FuzzRedaction: what a configuration says about credentials never reaches the
// inventory. The values of an MCP server's environment, the argument after a
// flag that names a credential, a "--token=..." argument and the user,
// password and query values of its URL are replaced by the reader, whatever
// the value holds. Each value starts with a marker, and the inventory (as
// JSON, so as every output format starts from it) must not contain the marker.
func FuzzRedaction(f *testing.F) {
	f.Add("abc", "--api-key", "x", "https://host/path")
	f.Add("a\"b\\c ", "--token", "\n", "http://h:80")
	f.Add("", "-p", "k", "")
	f.Add("sk-0123456789", "--password=", "ghp_0123456789abcdef", "stdio://x")
	f.Fuzz(func(t *testing.T, secret, flag, suffix, base string) {
		if len(secret)+len(flag)+len(suffix)+len(base) > 4096 {
			return
		}
		const marker = "CANARY-7f3a91"
		value := marker + secret
		// The flag must be one the reader recognizes as naming a credential.
		cred := "--" + "api-key"
		if looksSecretName(flag) && strings.HasPrefix(flag, "-") && !strings.Contains(flag, "=") {
			cred = flag
		}
		server := map[string]any{
			"command": "uvx",
			"args":    []string{"pkg", cred, value, "--token=" + value, "--note", suffix},
			"env":     map[string]string{"API_KEY": value, "OTHER": marker},
			"url":     "https://user:" + value + "@host.example/p?token=" + value + "&k=" + marker,
		}
		doc, err := json.Marshal(map[string]any{"mcpServers": map[string]any{"s": server}})
		if err != nil {
			return
		}
		r := newFuzzRoot(t)
		r.write(t, filepath.Join(r.home, ".claude.json"), doc)
		inv := Collect(Options{Catalog: fuzzCatalog,
			OS: "linux", Homes: []Home{{User: "fuzz", Dir: r.home}}, Path: r.bin, Env: func(string) string { return "" },
			Device: "fuzz-host", Now: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC), Agents: []string{"claude-code"}, Scopes: []string{ScopeUser},
		})
		var buf bytes.Buffer
		if err := inv.WriteJSON(&buf); err != nil {
			t.Fatal(err)
		}
		if len(inv.Artifacts) == 0 {
			t.Fatalf("the server was not read: %v", inv.Problems)
		}
		if bytes.Contains(buf.Bytes(), []byte(marker)) {
			t.Fatalf("a credential reached the inventory:\n%s", buf.Bytes())
		}
	})
}
