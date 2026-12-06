package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// managedSandbox is a sandbox with an owner key and a tag, and the file
// 'managed generate' wrote for an agent below the sandbox's system root.
func managedSandbox(t *testing.T, agent string) (*sandbox, string) {
	t.Helper()
	skipUnlessLinux(t)
	sb := newSandbox(t)
	sb.mustRun("keygen")
	sb.issue()
	sb.mustRun("managed", "generate", "--agent", agent, "--os", "linux", "--bin", "/usr/local/bin/agent-tag", "--out", sb.sysroot())
	rel := map[string]string{"codex": "etc/codex/requirements.toml", "claude-code": "etc/claude-code/managed-settings.json"}[agent]
	return sb, filepath.Join(sb.sysroot(), filepath.FromSlash(rel))
}

// The success check of v65: generate and verify on a temp root exit 0; the
// same verify after the hook line is deleted exits non-zero with
// managed-weaker.
func TestManagedGenerateThenVerify(t *testing.T) {
	sb, file := managedSandbox(t, "codex")
	r := sb.run("managed", "verify", "--root", sb.sysroot(), "--os", "linux")
	if r.code != exitOK || !strings.Contains(r.stdout, "codex") || !strings.Contains(r.stdout, "ok") || !strings.Contains(r.stdout, "signed by key") {
		t.Fatalf("verify of the generated file: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, l := range strings.Split(string(data), "\n") {
		if !strings.Contains(l, "attach --agent codex") {
			kept = append(kept, l)
		}
	}
	if err := os.WriteFile(file, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	r = sb.run("managed", "verify", "--root", sb.sysroot(), "--os", "linux")
	if r.code != exitInvalid || !strings.Contains(r.stdout, "managed-weaker") || !strings.Contains(r.stdout, "'agent-tag attach' on SessionStart is missing") {
		t.Errorf("verify after deleting the hook line: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestManagedVerifyDriftAndMissing(t *testing.T) {
	sb, file := managedSandbox(t, "claude-code")
	data, _ := os.ReadFile(file)
	if err := os.WriteFile(file, []byte(strings.Replace(string(data), `"timeout": 30`, `"timeout": 31`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	r := sb.run("managed", "verify", "--root", sb.sysroot(), "--os", "linux", "--json")
	var rep struct {
		OK     bool   `json:"ok"`
		Status string `json:"status"`
		Items  []struct {
			Kind, Status, Digest string
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &rep); err != nil {
		t.Fatalf("%v\n%s", err, r.stdout)
	}
	if r.code != exitInvalid || rep.OK || rep.Status != "managed-drift" || len(rep.Items) != 1 || !strings.Contains(rep.Items[0].Digest, "differs from the signed digest") {
		t.Errorf("a changed byte: %d %+v", r.code, rep)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	// The signed digest names the agent, so a deleted file is missing even
	// though nothing was named.
	r = sb.run("managed", "verify", "--root", sb.sysroot(), "--os", "linux")
	if r.code != exitInvalid || !strings.Contains(r.stdout, "managed-missing") {
		t.Errorf("a deleted file: %d\n%s", r.code, r.stdout)
	}
}

// A signed digest from a key this machine does not trust is refused, and
// does not make a changed file look as signed.
func TestManagedVerifyRefusesUntrustedDigest(t *testing.T) {
	sb, file := managedSandbox(t, "codex")
	al, err := filepath.Glob(filepath.Join(sb.home, "allowlists", "*.al"))
	if err != nil || len(al) != 1 {
		t.Fatalf("allow-lists: %v %v", al, err)
	}
	stolen := filepath.Join(t.TempDir(), "other.al")
	data, _ := os.ReadFile(al[0])
	if err := os.WriteFile(stolen, data, 0o644); err != nil {
		t.Fatal(err)
	}
	// Another machine: its own key, which does not trust the first.
	sb2 := newSandbox(t)
	sb2.mustRun("keygen")
	content, _ := os.ReadFile(file)
	root := t.TempDir()
	dest := filepath.Join(root, "etc", "codex", "requirements.toml")
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte(strings.Replace(string(content), "timeout = 30", "timeout = 31", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	r := sb2.run("managed", "verify", "--root", root, "--os", "linux", "--agent", "codex", "--allow-list", stolen)
	if r.code != exitInvalid || !strings.Contains(r.stdout, "refused") || !strings.Contains(r.stdout, "does not trust") {
		t.Errorf("an untrusted digest: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	if strings.Contains(r.stdout, "managed-drift") || !strings.Contains(r.stdout, "no signed digest") {
		t.Errorf("the refused digest must not count:\n%s", r.stdout)
	}
	// Trusting the key makes the same list count.
	sb2.mustRun("trust", filepath.Join(sb.home, "keys", filepath.Base(strings.TrimSuffix(al[0], ".al"))+".pub"))
	r = sb2.run("managed", "verify", "--root", root, "--os", "linux", "--agent", "codex", "--allow-list", stolen)
	if r.code != exitInvalid || !strings.Contains(r.stdout, "managed-drift") || strings.Contains(r.stdout, "refused") {
		t.Errorf("a trusted digest: %d\n%s%s", r.code, r.stdout, r.stderr)
	}
}

func TestManagedGenerateFlags(t *testing.T) {
	skipUnlessLinux(t)
	sb := newSandbox(t)
	if r := sb.run("managed"); r.code != exitUsage || !strings.Contains(r.stderr, "managed generate") {
		t.Errorf("managed: %d %s", r.code, r.stderr)
	}
	if r := sb.run("managed", "generate", "--agent", "cursor"); r.code != exitUsage || !strings.Contains(r.stderr, "no documented administrator-owned settings file") {
		t.Errorf("an agent without a managed file: %d %s", r.code, r.stderr)
	}
	if r := sb.run("managed", "generate", "--agent", "codex", "--os", "plan9"); r.code != exitUsage {
		t.Errorf("an unknown os: %d %s", r.code, r.stderr)
	}
	sb.mustRun("keygen")
	if r := sb.run("managed", "generate", "--agent", "codex"); r.code != exitInvalid || !strings.Contains(r.stderr, "no tag") {
		t.Errorf("no tag: %d %s", r.code, r.stderr)
	}
	id := sb.issue()
	// Printing writes nothing and records the digest in the allow-list.
	r := sb.mustRun("managed", "generate", "--agent", "claude-code", "--os", "windows", "--bin", `C:\Program Files\agent-tag\agent-tag.exe`)
	if !strings.Contains(r.stdout, `== C:\Program Files\ClaudeCode\managed-settings.json`) || !strings.Contains(r.stdout, id) || !strings.Contains(r.stdout, "recorded in the allow-list") {
		t.Errorf("printed output:\n%s", r.stdout)
	}
	// The same file again changes nothing.
	r = sb.mustRun("managed", "generate", "--agent", "claude-code", "--os", "windows", "--bin", `C:\Program Files\agent-tag\agent-tag.exe`)
	if !strings.Contains(r.stdout, "already in the allow-list") {
		t.Errorf("a second generate:\n%s", r.stdout)
	}
	// --no-sign leaves the allow-list as it is.
	before, _ := filepath.Glob(filepath.Join(sb.home, "allowlists", "*.al"))
	sb.mustRun("managed", "generate", "--agent", "codex", "--os", "macos", "--bin", "/usr/local/bin/agent-tag", "--no-sign", "--out", t.TempDir())
	after, _ := filepath.Glob(filepath.Join(sb.home, "allowlists", "*.al"))
	if len(before) != 1 || len(after) != 1 {
		t.Fatalf("allow-lists %v %v", before, after)
	}
	b, _ := os.ReadFile(before[0])
	a, _ := os.ReadFile(after[0])
	if string(a) != string(b) {
		t.Error("--no-sign changed the allow-list")
	}
	// The allow-list tool lists the digest as an entry of kind managed.
	if r := sb.mustRun("allow", "--list"); !strings.Contains(r.stdout, "managed") || !strings.Contains(r.stdout, "claude-code:windows") {
		t.Errorf("allow --list does not show the digest:\n%s", r.stdout)
	}
}

// watch says once that a running agent has neither a hook nor a managed
// file.
func TestManagedWatchAlertsOnce(t *testing.T) {
	skipUnlessLinux(t)
	sb := newSandbox(t)
	var out, errb strings.Builder
	app := &App{Stdout: &out, Stderr: &errb, managedRoot: sb.sysroot()}
	mw := app.newManagedWatch(catalog.Default())
	rows := []reconcile.Row{{Role: reconcile.RoleAgent, CatalogAgent: "Claude Code"}, {Role: reconcile.RoleAgent, CatalogAgent: "Cursor CLI agent"}}
	mw.check(rows)
	mw.check(rows)
	if n := strings.Count(errb.String(), "nothing hooks it"); n != 1 || !strings.Contains(errb.String(), "Claude Code runs here") || strings.Contains(errb.String(), "Cursor") {
		t.Errorf("want one alert for Claude Code, got:\n%s", errb.String())
	}
	// A managed file silences it.
	sb.mustRun("keygen")
	sb.issue()
	sb.mustRun("managed", "generate", "--agent", "codex", "--os", "linux", "--bin", "/usr/local/bin/agent-tag", "--out", sb.sysroot())
	errb.Reset()
	mw = app.newManagedWatch(catalog.Default())
	mw.check([]reconcile.Row{{Role: reconcile.RoleAgent, CatalogAgent: "Codex CLI"}})
	if errb.Len() != 0 {
		t.Errorf("codex is managed: %s", errb.String())
	}
	// So does an attach hook of the user.
	errb.Reset()
	claude := filepath.Join(sb.user(), ".claude")
	if err := os.MkdirAll(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(claude, "settings.json"), []byte(`{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"/usr/local/bin/agent-tag","args":["attach"]}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	mw = app.newManagedWatch(catalog.Default())
	mw.check(rows[:1])
	if errb.Len() != 0 {
		t.Errorf("claude has a hook: %s", errb.String())
	}
}

// doctor has a section for the managed settings: a user hook alone is a pass
// that says so, a managed file is a pass, a weaker one fails, a changed one
// warns.
func TestManagedDoctorSection(t *testing.T) {
	sb, file := managedSandbox(t, "claude-code")
	sb.now = func() time.Time { return time.Now().Add(26 * time.Hour) }
	sb.bin["claude"] = "/usr/bin/claude"
	golden(t, "doctor-managed-ok", sb.stream(sb.run("doctor")))

	data, _ := os.ReadFile(file)
	if err := os.WriteFile(file, []byte(strings.Replace(string(data), `"timeout": 30`, `"timeout": 31`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	golden(t, "doctor-managed-drift", sb.stream(sb.run("doctor")))

	if err := os.WriteFile(file, []byte(strings.Replace(string(data), `"allowManagedHooksOnly": true`, `"allowManagedHooksOnly": false`, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	r := sb.run("doctor")
	if r.code != exitInvalid {
		t.Errorf("a weaker managed file must fail doctor, exit %d", r.code)
	}
	golden(t, "doctor-managed-weaker", sb.stream(r))

	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	golden(t, "doctor-managed-missing", sb.stream(sb.run("doctor")))
	// A user hook alone is not a warning, but the section says it is not managed.
	claude := filepath.Join(sb.user(), ".claude")
	if err := os.MkdirAll(claude, 0o755); err != nil {
		t.Fatal(err)
	}
	hook := `{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"/usr/local/bin/agent-tag","args":["attach"]}]}]}}`
	if err := os.WriteFile(filepath.Join(claude, "settings.json"), []byte(hook), 0o644); err != nil {
		t.Fatal(err)
	}
	golden(t, "doctor-managed-user-hook", sb.stream(sb.run("doctor")))
}
