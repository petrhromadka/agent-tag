package managed

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/inventory"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const (
	testTag = "agt2_56475aa75463474c0285df5dbf2bcab7_9f2c41d07be3a815"
)

// testBin is the agent-tag path of an operating system in the golden files.
func testBin(osName string) string {
	if osName == "windows" {
		return `C:\Program Files\agent-tag\agent-tag.exe`
	}
	return "/usr/local/bin/agent-tag"
}

func generate(t *testing.T, kind, osName string) *Result {
	t.Helper()
	res, err := Generate(catalog.Default(), Options{Agent: kind, OS: osName, TagID: testTag, Bin: testBin(osName)})
	if err != nil {
		t.Fatalf("Generate(%s, %s): %v", kind, osName, err)
	}
	return res
}

var platforms = []string{"linux", "macos", "windows"}

// The generated files are the golden files, per agent and operating system.
func TestManagedGolden(t *testing.T) {
	for _, kind := range Agents(catalog.Default()) {
		for _, osName := range platforms {
			res := generate(t, kind, osName)
			for _, f := range res.Files {
				name := kind + "-" + osName + "-" + f.Name
				path := filepath.Join("testdata", "golden", name)
				if *update {
					if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, f.Content, 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(path)
				if err != nil {
					t.Fatalf("%v (run the tests with -update to create it)", err)
				}
				if string(want) != string(f.Content) {
					t.Errorf("%s differs from %s (run with -update if the change is intended):\n--- got\n%s--- want\n%s", name, path, f.Content, want)
				}
			}
		}
	}
}

// Each generated file parses with the rules of its format, and what it says
// is what the catalog says it must forbid.
func TestManagedGeneratedFilesParse(t *testing.T) {
	cat := catalog.Default()
	for _, kind := range Agents(cat) {
		for _, osName := range platforms {
			res := generate(t, kind, osName)
			for _, f := range res.Files {
				switch f.Format {
				case catalog.ManagedJSON:
					var v map[string]any
					if err := json.Unmarshal(f.Content, &v); err != nil {
						t.Errorf("%s %s %s is not JSON: %v", kind, osName, f.Name, err)
					}
				case catalog.ManagedTOML:
					if err := strictTOML(string(f.Content)); err != nil {
						t.Errorf("%s %s %s is not TOML: %v\n%s", kind, osName, f.Name, err, f.Content)
					}
					if _, err := inventory.ParseTOML(f.Content); err != nil {
						t.Errorf("%s %s %s: the inventory's TOML reader refuses it: %v", kind, osName, f.Name, err)
					}
				case catalog.ManagedMobileconfig:
					text := string(f.Content)
					if !strings.HasPrefix(text, "<?xml") || !strings.Contains(text, "<plist version=\"1.0\">") || strings.Count(text, "<dict>") != strings.Count(text, "</dict>") {
						t.Errorf("%s %s %s is not a property list:\n%s", kind, osName, f.Name, text)
					}
					got, err := plistValue(f.Content, "requirements_toml_base64")
					if err != nil || string(got) != string(res.Settings().Content) {
						t.Errorf("%s %s: the profile does not carry the settings file: %v", kind, osName, err)
					}
				default:
					t.Errorf("unexpected format %s", f.Format)
				}
			}
			if ws := Weaknesses(kind, res.Settings().Content); len(ws) > 0 {
				t.Errorf("%s %s: the generated file is weaker than it must be: %v", kind, osName, ws)
			}
		}
	}
}

// The generated file forbids every bypass setting the catalog lists (v41).
func TestManagedForbidsCatalogBypass(t *testing.T) {
	cat := catalog.Default()
	for _, kind := range Agents(cat) {
		a := cat.Kind(kind)
		content := string(generate(t, kind, "linux").Settings().Content)
		bypass := 0
		for _, s := range a.UnsafeSettings {
			if s.Mode != catalog.ModeBypass || s.Path == "" {
				continue
			}
			bypass++
			switch kind {
			case "claude-code":
				if s.Key != "permissions.defaultMode" || s.Value != "bypassPermissions" {
					t.Errorf("%s: a new bypass setting %s=%s: say how managed settings forbid it", kind, s.Key, s.Value)
				}
				if !strings.Contains(content, `"disableBypassPermissionsMode": "disable"`) {
					t.Errorf("%s: bypassPermissions is not forbidden:\n%s", kind, content)
				}
			case "codex":
				if s.Key != "sandbox_mode" {
					t.Errorf("%s: a new bypass setting %s=%s: say how requirements.toml forbids it", kind, s.Key, s.Value)
				}
				v, err := inventory.ParseTOML([]byte(content))
				if err != nil {
					t.Fatal(err)
				}
				modes, _ := v.(map[string]any)["allowed_sandbox_modes"].([]any)
				if len(modes) == 0 || slices.Contains(modes, any(s.Value)) {
					t.Errorf("%s: allowed_sandbox_modes %v allows %s", kind, modes, s.Value)
				}
			}
		}
		if bypass == 0 {
			t.Errorf("%s lists no bypass setting: the test checks nothing", kind)
		}
		for _, m := range a.UnsafeModes {
			if m.Mode == catalog.ModeBypass && m.Flag == "--dangerously-skip-permissions" && !strings.Contains(content, "disableBypassPermissionsMode") {
				t.Errorf("%s: %s is not forbidden", kind, m.Flag)
			}
		}
	}
}

// The integrate plans and the catalog agree on where a managed file goes.
func TestManagedPathsMatchCatalog(t *testing.T) {
	cat := catalog.Default()
	for _, kind := range Agents(cat) {
		for _, osName := range platforms {
			f := generate(t, kind, osName).Settings()
			m, _ := cat.Kind(kind).ManagedSettingsFile(osName)
			if f.Dest != m.Path || f.Rel != Stage(m.Path) {
				t.Errorf("%s %s: %s / %s, catalog %s", kind, osName, f.Dest, f.Rel, m.Path)
			}
		}
	}
	for _, c := range []struct{ in, want string }{
		{"/etc/codex/requirements.toml", "etc/codex/requirements.toml"},
		{`C:\Program Files\ClaudeCode\managed-settings.json`, "Program Files/ClaudeCode/managed-settings.json"},
		{`%ProgramData%\OpenAI\Codex\requirements.toml`, "ProgramData/OpenAI/Codex/requirements.toml"},
		{"/Library/Application Support/ClaudeCode/managed-settings.json", "Library/Application Support/ClaudeCode/managed-settings.json"},
	} {
		if got := Stage(c.in); got != c.want {
			t.Errorf("Stage(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// deploy writes a generated result below root, as 'managed generate --out'
// does.
func deploy(t *testing.T, root string, res *Result) {
	t.Helper()
	for _, f := range res.Files {
		path := filepath.Join(root, filepath.FromSlash(f.Rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, f.Content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func verify(t *testing.T, root, osName string, digests []SignedDigest, agents ...string) *Report {
	t.Helper()
	rep, err := Verify(VerifyOptions{Cat: catalog.Default(), OS: osName, Root: root, Agents: agents, Digests: digests})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func statusOf(t *testing.T, rep *Report, kind string) Item {
	t.Helper()
	for _, i := range rep.Items {
		if i.Kind == kind {
			return i
		}
	}
	t.Fatalf("no item for %s in %+v", kind, rep.Items)
	return Item{}
}

// verify on a temp root: the generated file passes; removing a hook gives
// managed-weaker; a changed byte gives managed-drift; a missing file gives
// managed-missing.
func TestManagedVerify(t *testing.T) {
	for _, kind := range Agents(catalog.Default()) {
		for _, osName := range platforms {
			t.Run(kind+"-"+osName, func(t *testing.T) {
				res := generate(t, kind, osName)
				digests := []SignedDigest{{Name: res.DigestName, Hash: res.Digest, Signer: "abc", Seq: 3}}
				root := t.TempDir()
				deploy(t, root, res)
				path := filepath.Join(root, filepath.FromSlash(res.Settings().Rel))

				rep := verify(t, root, osName, digests)
				if it := statusOf(t, rep, kind); !rep.OK() || it.Status != StatusOK || !strings.HasPrefix(it.Digest, "signed by key abc, seq 3") {
					t.Fatalf("the generated file does not pass: %+v", rep.Items)
				}
				// Without a signed digest the same file passes and says so.
				if it := statusOf(t, verify(t, root, osName, nil), kind); it.Status != StatusOK || !strings.HasPrefix(it.Digest, "no signed digest") {
					t.Errorf("no digest: %+v", it)
				}

				content := string(res.Settings().Content)
				// A removed tool hook.
				attachMark, hookMark, timeout := " attach ", "hook PreToolUse", "timeout = 30"
				if kind == "claude-code" { // the exec form: one argument per line
					attachMark, hookMark, timeout = `"attach"`, `"hook"`, `"timeout": 30`
				}
				weaker := removeLine(t, content, hookMark)
				mustWrite(t, path, weaker)
				if it := statusOf(t, verify(t, root, osName, digests), kind); it.Status != StatusWeaker || !hasProblem(it, "PreToolUse") {
					t.Errorf("a removed tool hook: %+v", it)
				}
				// A removed attach hook.
				mustWrite(t, path, removeLine(t, content, attachMark))
				if it := statusOf(t, verify(t, root, osName, nil), kind); it.Status != StatusWeaker || !hasProblem(it, "attach") {
					t.Errorf("a removed attach hook: %+v", it)
				}
				// Bypass allowed, user hooks run.
				for _, c := range bypassEdits(kind) {
					mustWrite(t, path, strings.Replace(content, c.from, c.to, 1))
					if it := statusOf(t, verify(t, root, osName, nil), kind); it.Status != StatusWeaker || !hasProblem(it, c.problem) {
						t.Errorf("%s: %+v", c.problem, it)
					}
				}
				// A changed byte that keeps every required entry: drift, with a
				// signed digest only.
				changed := strings.Replace(content, timeout, strings.Replace(timeout, "30", "31", 1), 1)
				if changed == content {
					t.Fatalf("no %q to change", timeout)
				}
				mustWrite(t, path, changed)
				if it := statusOf(t, verify(t, root, osName, digests), kind); it.Status != StatusDrift {
					t.Errorf("a changed byte: %+v", it)
				}
				if it := statusOf(t, verify(t, root, osName, nil), kind); it.Status != StatusOK {
					t.Errorf("a changed byte without a digest is not detected, by design: %+v", it)
				}
				// Not JSON, not TOML.
				mustWrite(t, path, "{")
				if it := statusOf(t, verify(t, root, osName, digests), kind); it.Status != StatusWeaker {
					t.Errorf("garbage: %+v", it)
				}
				// Missing.
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if it := statusOf(t, verify(t, root, osName, digests), kind); it.Status != StatusMissing || verify(t, root, osName, digests).OK() {
					t.Errorf("a missing file: %+v", it)
				}
				// A signed digest names the agent: it must be managed even when
				// nothing else says so.
				if rep := verify(t, root, osName, digests); len(rep.Items) != 1 || rep.Items[0].Kind != kind {
					t.Errorf("a signed digest should require the file: %+v", rep.Items)
				}
			})
		}
	}
}

func removeLine(t *testing.T, content, substr string) string {
	t.Helper()
	var out []string
	removed := 0
	for _, l := range strings.Split(content, "\n") {
		if strings.Contains(l, substr) {
			removed++
			continue
		}
		out = append(out, l)
	}
	if removed == 0 {
		t.Fatalf("no line with %q in\n%s", substr, content)
	}
	return strings.Join(out, "\n")
}

type edit struct{ from, to, problem string }

func bypassEdits(kind string) []edit {
	if kind == "claude-code" {
		return []edit{
			{`"disableBypassPermissionsMode": "disable"`, `"disableBypassPermissionsMode": "off"`, "bypass"},
			{`"allowManagedHooksOnly": true`, `"allowManagedHooksOnly": false`, "allowManagedHooksOnly"},
		}
	}
	return []edit{
		{`allowed_sandbox_modes = ["read-only", "workspace-write"]`, `allowed_sandbox_modes = ["read-only", "workspace-write", "danger-full-access"]`, "danger-full-access"},
		{`allowed_sandbox_modes = ["read-only", "workspace-write"]`, ``, "allowed_sandbox_modes"},
		{`allow_managed_hooks_only = true`, `allow_managed_hooks_only = false`, "allow_managed_hooks_only"},
		{"hooks = true", "hooks = false", "hooks"},
	}
}

func hasProblem(it Item, substr string) bool {
	for _, p := range it.Problems {
		if strings.Contains(p, substr) {
			return true
		}
	}
	return false
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Without --agent, verify checks the agents that are installed, that have a
// file or that a digest names, and no others.
func TestManagedVerifyTargets(t *testing.T) {
	res := generate(t, "codex", "linux")
	root := t.TempDir()
	if rep := verify(t, root, "linux", nil); len(rep.Items) != 0 || rep.OK() {
		t.Errorf("an empty root has nothing to verify and is not ok: %+v", rep)
	}
	deploy(t, root, res)
	rep := verify(t, root, "linux", nil)
	if len(rep.Items) != 1 || rep.Items[0].Kind != "codex" || !rep.OK() {
		t.Errorf("only codex has a file: %+v", rep.Items)
	}
	rep = verify(t, root, "linux", nil, "claude-code")
	if len(rep.Items) != 1 || rep.Items[0].Status != StatusMissing {
		t.Errorf("an agent named is required: %+v", rep.Items)
	}
	rep, err := Verify(VerifyOptions{Cat: catalog.Default(), OS: "linux", Root: root, Installed: map[string]bool{"claude-code": true}})
	if err != nil || len(rep.Items) != 2 || rep.OK() {
		t.Errorf("an installed agent without a file is missing: %+v %v", rep.Items, err)
	}
	if _, err := Verify(VerifyOptions{Cat: catalog.Default(), OS: "linux", Root: root, Agents: []string{"cursor"}}); err == nil {
		t.Error("cursor has no managed settings: want an error")
	}
	if _, err := Verify(VerifyOptions{Cat: catalog.Default(), OS: "plan9", Root: root}); err == nil {
		t.Error("want an error for an unknown os")
	}
}

// On macOS, Codex's profile is read from the preferences the OS keeps for it
// when there is no requirements.toml.
func TestManagedVerifyMDMPayload(t *testing.T) {
	res := generate(t, "codex", "macos")
	if len(res.Files) != 2 || res.Files[1].Role != catalog.ManagedMDM {
		t.Fatalf("codex on macos should give the settings file and a profile: %+v", res.Files)
	}
	root := t.TempDir()
	prefs := filepath.Join(root, "Library", "Managed Preferences", "com.openai.codex.plist")
	if err := os.MkdirAll(filepath.Dir(prefs), 0o755); err != nil {
		t.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(res.Settings().Content)
	plist := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>requirements_toml_base64</key><string>` + b64 + `</string></dict></plist>`
	mustWrite(t, prefs, plist)
	digests := []SignedDigest{{Name: res.DigestName, Hash: res.Digest, Signer: "abc", Seq: 1}}
	it := statusOf(t, verify(t, root, "macos", digests, "codex"), "codex")
	if it.Status != StatusOK || it.Via != "mdm" || it.Path != prefs {
		t.Errorf("an installed profile: %+v", it)
	}
	// A weaker payload.
	weak := strings.Replace(string(res.Settings().Content), "allow_managed_hooks_only = true", "allow_managed_hooks_only = false", 1)
	mustWrite(t, prefs, strings.Replace(plist, b64, base64.StdEncoding.EncodeToString([]byte(weak)), 1))
	if it := statusOf(t, verify(t, root, "macos", digests, "codex"), "codex"); it.Status != StatusWeaker {
		t.Errorf("a weaker payload: %+v", it)
	}
	// A binary property list cannot be read here: said, and missing.
	mustWrite(t, prefs, "bplist00\x00")
	it = statusOf(t, verify(t, root, "macos", digests, "codex"), "codex")
	if it.Status != StatusMissing || !hasProblem(it, "plutil") {
		t.Errorf("a binary plist: %+v", it)
	}
	// A file wins over the profile.
	deploy(t, root, res)
	if it := statusOf(t, verify(t, root, "macos", digests, "codex"), "codex"); it.Status != StatusOK || it.Via != "file" {
		t.Errorf("a file: %+v", it)
	}
}

func TestManagedGenerateErrors(t *testing.T) {
	cat := catalog.Default()
	for name, o := range map[string]Options{
		"unknown agent": {Agent: "cursor", OS: "linux", TagID: testTag, Bin: "/usr/local/bin/agent-tag"},
		"unknown os":    {Agent: "codex", OS: "plan9", TagID: testTag, Bin: "/usr/local/bin/agent-tag"},
		"bad tag":       {Agent: "codex", OS: "linux", TagID: "x", Bin: "/usr/local/bin/agent-tag"},
		"relative bin":  {Agent: "codex", OS: "linux", TagID: testTag, Bin: "agent-tag"},
	} {
		if _, err := Generate(cat, o); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
	if _, err := OSName("darwin"); err != nil {
		t.Error(err)
	}
}

// --fail-closed and --record-args reach the file.
func TestManagedGenerateOptions(t *testing.T) {
	res, err := Generate(catalog.Default(), Options{Agent: "claude-code", OS: "linux", TagID: testTag, Bin: "/usr/local/bin/agent-tag", FailClosed: true, RecordArgs: true})
	if err != nil {
		t.Fatal(err)
	}
	c := string(res.Settings().Content)
	if !strings.Contains(c, "UserPromptSubmit") || !strings.Contains(c, "--fail-closed") || !strings.Contains(c, "--record-args") {
		t.Errorf("options missing from\n%s", c)
	}
	if Digest(res.Settings().Content) != res.Digest || DigestName("codex", "linux") != "codex:linux" {
		t.Error("digest")
	}
}

// strictTOML is a minimal TOML reader, independent of the inventory's: it
// accepts only the shapes managed files use (comments, [tables], [[arrays of
// tables]], and key = value with a quoted string, an integer, a boolean or an
// array of quoted strings) and refuses anything else.
func strictTOML(s string) error {
	key := regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)
	str := regexp.MustCompile(`^("([^"\\]|\\.)*"|'[^']*')$`)
	tables := map[string]bool{}
	cur := ""
	for n, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "[["):
			if !strings.HasSuffix(line, "]]") || !key.MatchString(line[2:len(line)-2]) {
				return fmt.Errorf("line %d: bad array of tables %q", n+1, line)
			}
			cur = line
		case strings.HasPrefix(line, "["):
			if !strings.HasSuffix(line, "]") || !key.MatchString(line[1:len(line)-1]) {
				return fmt.Errorf("line %d: bad table %q", n+1, line)
			}
			if tables[line] {
				return fmt.Errorf("line %d: table %s defined twice", n+1, line)
			}
			tables[line] = true
			cur = line
		default:
			k, v, ok := strings.Cut(line, " = ")
			if !ok || !key.MatchString(k) {
				return fmt.Errorf("line %d: not a key = value: %q", n+1, line)
			}
			switch {
			case str.MatchString(v), v == "true", v == "false":
			case isInt(v):
			case strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]"):
				for _, e := range strings.Split(strings.Trim(v, "[]"), ", ") {
					if e != "" && !str.MatchString(e) {
						return fmt.Errorf("line %d: array element %q", n+1, e)
					}
				}
			default:
				return fmt.Errorf("line %d: value %q (in %s)", n+1, v, cur)
			}
		}
	}
	return nil
}

func isInt(v string) bool { _, err := strconv.Atoi(v); return err == nil }

// strictTOML itself refuses what it should (a guard for the test).
func TestManagedStrictTOMLRefuses(t *testing.T) {
	for _, bad := range []string{"a = ", "a == 1", "[x\n", "a = 'x\n", "[t]\n[t]\n", "a b = 1"} {
		if err := strictTOML(bad); err == nil {
			t.Errorf("strictTOML accepted %q", bad)
		}
	}
	if err := strictTOML("# c\nallow = true\n\n[[a.b]]\nx = ['y', \"z\"]\nn = 3\n"); err != nil {
		t.Error(err)
	}
}
