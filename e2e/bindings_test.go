package e2e

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// refusedFor returns the refused launch records of a tag.
func (e *env) refusedFor(id string) []launchRecord {
	e.t.Helper()
	var out []launchRecord
	for _, r := range e.launchLog() {
		if r.Event == "refused" && r.TagID == id {
			out = append(out, r)
		}
	}
	return out
}

// A tag bound to the SHA-256 of one executable runs that executable and
// refuses any other, before starting it.
func TestExeBinding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	e.keygen()
	id, _ := e.issue("--exe-file", selfExe(t))
	if v := e.mustDo("verify", id); !strings.Contains(v, "sha256:"+sha256File(t, selfExe(t))) {
		t.Fatalf("verify does not show the binding:\n%s", v)
	}

	e.mustDo("run", "--tag", id, "--", selfExe(t))
	if !exists(out) {
		t.Fatal("the bound executable did not run")
	}

	// Another binary (agent-tag itself) is refused with the launcher exit
	// code and never starts: "agent-tag version" would print its version.
	stdout, errs, code := e.do("run", "--tag", id, "--", bin, "version")
	if code != 125 || !strings.Contains(errs, "is not allowed") || strings.Contains(stdout, "agent-tag") {
		t.Fatalf("run of another binary: code %d, stdout %q, stderr %q", code, stdout, errs)
	}
	if r := e.refusedFor(id); len(r) != 1 || !strings.Contains(r[0].Reason, "executable") {
		t.Fatalf("refused launch records: %+v", r)
	}
	if _, errs, code := e.do("verify", "--exe", bin, id); code != 1 || !strings.Contains(errs, "is not allowed") {
		t.Fatalf("verify --exe of another binary: code %d, stderr %q", code, errs)
	}
	e.mustDo("verify", "--exe", selfExe(t), id)
}

// A tag allows the permission modes of its modes binding and everything below them: without one the
// launcher refuses an agent whose command line asks for bypass or auto-approve, before starting it.
func TestModesBinding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	e.keygen()
	claude := fakeAgent(t, "claude")
	plain, _ := e.issue("--kind", "claude-code", "--exe-file", claude)
	auto, _ := e.issue("--kind", "claude-code", "--exe-file", claude, "--mode", "auto-approve")
	bypass, _ := e.issue("--kind", "claude-code", "--exe-file", claude, "--mode", "bypass")
	if v := e.mustDo("verify", bypass); !strings.Contains(v, "modes") || !strings.Contains(v, "bypass") {
		t.Fatalf("verify does not show the modes binding:\n%s", v)
	}
	if _, errs, code := e.do("issue", "--owner", "o", "--agent", "a", "--kind", "claude-code", "--mode", "yolo"); code == 0 || !strings.Contains(errs, "yolo") {
		t.Fatalf("issue --mode yolo: code %d, stderr %q", code, errs)
	}

	// The default mode runs with every tag.
	e.mustDo("run", "--tag", plain, "--", claude)
	if !exists(out) {
		t.Fatal("the agent did not run in the default mode")
	}
	_ = os.Remove(out)

	// Refused before the agent starts: exit 125, nothing written, a refused record.
	for _, c := range []struct {
		tag  string
		args []string
		mode string
	}{
		{plain, []string{"--dangerously-skip-permissions"}, "bypass"},
		{plain, []string{"--permission-mode", "acceptEdits"}, "auto-approve"},
		{plain, []string{"--permission-mode=bypassPermissions"}, "bypass"},
		{auto, []string{"--dangerously-skip-permissions"}, "bypass"},
	} {
		args := append([]string{"run", "--tag", c.tag, "--", claude}, c.args...)
		_, errs, code := e.do(args...)
		if code != 125 || !strings.Contains(errs, c.mode+" mode") {
			t.Errorf("run %v with tag modes of %.8s: code %d, stderr %q, want 125 and %q", c.args, c.tag, code, errs, c.mode+" mode")
		}
		if exists(out) {
			t.Fatalf("the agent started although %v was refused", c.args)
		}
	}
	if r := e.refusedFor(plain); len(r) != 3 || !strings.Contains(r[0].Reason, "mode") {
		t.Errorf("refused launch records of the plain tag: %+v", r)
	}

	// Allowed: the loosest mode of the tag and everything below.
	for _, c := range []struct {
		tag  string
		args []string
	}{
		{auto, []string{"--permission-mode", "acceptEdits"}},
		{bypass, []string{"--dangerously-skip-permissions"}},
		{bypass, []string{"--permission-mode", "acceptEdits"}},
	} {
		args := append([]string{"run", "--tag", c.tag, "--", claude}, c.args...)
		_, errs, code := e.do(args...)
		if code != 0 {
			t.Errorf("run %v with tag %.8s: code %d, stderr %q, want 0", c.args, c.tag, code, errs)
		}
		if !exists(out) {
			t.Errorf("the agent did not run for %v", c.args)
		}
		_ = os.Remove(out)
	}

	// The environment counts too: Claude Code's own variable for the bypass.
	e.extra = append(e.extra, "CLAUDE_CODE_EVEN_MORE_DANGEROUSLY_SKIP_PERMISSIONS=1")
	if _, errs, code := e.do("run", "--tag", plain, "--", claude); code != 125 || !strings.Contains(errs, "bypass mode") {
		t.Errorf("run with the bypass variable set: code %d, stderr %q, want 125 and a bypass mode refusal", code, errs)
	}
	if exists(out) {
		t.Fatal("the agent started although the bypass variable was refused")
	}
}

// For a script the launcher checks the interpreter the OS runs and records
// the script; a sha256 binding may name the script.
func TestScriptLaunch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("#! scripts are a Unix feature")
	}
	bin := buildBinary(t)
	e := newEnv(t, bin)
	script := filepath.Join(t.TempDir(), "agent.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	e.keygen()
	id, _ := e.issue("--exe-file", script)
	e.mustDo("run", "--tag", id, "--", script)
	var start *launchRecord
	for _, r := range e.launchLog() {
		if r.Event == "start" && r.TagID == id {
			start = &r
		}
	}
	if start == nil || start.ExePath != "/bin/sh" || start.ExeSHA256 != sha256File(t, "/bin/sh") ||
		start.ScriptPath != script || start.ScriptSHA256 != sha256File(t, script) {
		t.Fatalf("start record: %+v", start)
	}
}

// A tag bound to another account is refused; --this-user binds the caller.
func TestUserBinding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	out := filepath.Join(t.TempDir(), "out.json")
	e.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	e.keygen()

	me := proc.CurrentUser()
	other := "sid:S-1-5-21-1000000000-2000000000-3000000000-4242"
	if runtime.GOOS != "windows" {
		uid, err := strconv.Atoi(me.ID)
		if err != nil {
			t.Fatal(err)
		}
		other = "uid:" + strconv.Itoa(uid+1)
	}
	id, _ := e.issue("--user", other)
	_, errs, code := e.do("run", "--tag", id, "--", selfExe(t))
	if code != 125 || !strings.Contains(errs, "account") || exists(out) {
		t.Fatalf("run as another account: code %d, stderr %q", code, errs)
	}

	mine, _ := e.issue("--this-user")
	if v := e.mustDo("verify", mine); !strings.Contains(v, me.ID) {
		t.Fatalf("--this-user did not bind %s:\n%s", me.ID, v)
	}
	e.mustDo("run", "--tag", mine, "--", selfExe(t))
	if !exists(out) {
		t.Fatal("the agent did not run under a tag bound to the current account")
	}
}

// A signer binding matches only a valid code signature of that publisher.
// Linux has no code signatures, so such a tag never matches there.
func TestSignerBinding(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	e.keygen()
	// The publisher names the OS reports for a system program. Apple
	// renamed its own signing identity over time.
	var exe string
	var publishers []string
	switch runtime.GOOS {
	case "windows":
		p, err := exec.LookPath("pwsh")
		if err != nil {
			t.Skip("pwsh.exe not installed")
		}
		exe, publishers = p, []string{"Microsoft Corporation"}
	case "darwin":
		exe, publishers = "/bin/ls", []string{"macOS Software Signing", "Software Signing"}
	default:
		exe = "/bin/sh"
	}
	bad, _ := e.issue("--signer", "Someone Else, Inc.")

	if publishers == nil {
		if _, errs, code := e.do("verify", "--exe", exe, bad); code != 1 || !strings.Contains(errs, "no code signatures on this system") {
			t.Fatalf("signer binding on %s: code %d, stderr %q", runtime.GOOS, code, errs)
		}
		return
	}
	type result struct {
		Valid bool   `json:"valid"`
		Error string `json:"error"`
		Exe   struct {
			Path     string `json:"path"`
			Signer   string `json:"signer"`
			ValidSig bool   `json:"valid_signature"`
		} `json:"exe"`
	}
	// verify --exe reports the program's signature even when the binding
	// does not match.
	var found result
	stdout, _, _ := e.do("verify", "--json", "--exe", exe, bad)
	if err := json.Unmarshal([]byte(stdout), &found); err != nil || !found.Exe.ValidSig || !slices.Contains(publishers, found.Exe.Signer) {
		t.Fatalf("signature of %s: %+v, want a valid signature by one of %q", exe, found, publishers)
	}
	signer := found.Exe.Signer
	good, _ := e.issue("--signer", signer)

	var res result
	stdout, errs, code := e.do("verify", "--json", "--exe", exe, good)
	if err := json.Unmarshal([]byte(stdout), &res); err != nil || code != 0 || !res.Valid || !res.Exe.ValidSig || res.Exe.Signer != signer {
		t.Fatalf("verify --exe %s: code %d, %+v, stdout %s, stderr %s", exe, code, res, stdout, errs)
	}
	if _, errs, code := e.do("verify", "--exe", exe, bad); code != 1 || !strings.Contains(errs, "signer:"+signer) {
		t.Fatalf("other signer: code %d, stderr %q", code, errs)
	}
	if runtime.GOOS == "darwin" {
		// Go signs test binaries ad hoc on Apple silicon (and not at all on
		// Intel). An ad-hoc signature verifies, but it is not chained to
		// Apple's root, so it must not count as a valid signature.
		var adhoc result
		stdout, _, _ := e.do("verify", "--json", "--exe", selfExe(t), good)
		if err := json.Unmarshal([]byte(stdout), &adhoc); err != nil || adhoc.Valid || adhoc.Exe.Path == "" ||
			adhoc.Exe.ValidSig || !strings.Contains(adhoc.Error, "is not allowed") {
			t.Fatalf("ad-hoc signed test binary: %+v, stdout %s", adhoc, stdout)
		}
	}
	// The launcher enforces the same binding.
	args := []string{"run", "--tag", good, "--", exe}
	if runtime.GOOS == "windows" {
		args = append(args, "-NoProfile", "-Command", "exit 0")
	}
	e.mustDo(args...)
	if _, _, code := e.do("run", "--tag", bad, "--", exe); code != 125 {
		t.Fatalf("run with another signer: code %d, want 125", code)
	}
}

// policyBinary builds agent-tag with its machine policy directory moved to
// dir. Release builds cannot be redirected: the directory is fixed per OS.
func policyBinary(t *testing.T, dir string, skipOwnerCheck bool) string {
	t.Helper()
	flags := []string{"-X 'github.com/petrhromadka/agent-tag/internal/policy.testDir=" + dir + "'"}
	if skipOwnerCheck {
		flags = append(flags, "-X github.com/petrhromadka/agent-tag/internal/policy.testInsecure=1")
	}
	return buildBinary(t, flags...)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// signV1 issues a legacy format 1 tag with the owner key in e's store.
func signV1(t *testing.T, e *env, fp string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(e.home, "keys", fp[:12]+".key"))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := tag.ParsePrivateKey(string(data))
	if err != nil {
		t.Fatal(err)
	}
	id, err := tag.NewID(fp[:12])
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	token, err := tag.Sign(priv, tag.Payload{
		V: tag.Version1, ID: id, KID: fp[:12], Owner: "Petr Hromádka", Agent: "legacy-bot",
		IssuedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestMachinePolicy(t *testing.T) {
	policyDir := filepath.Join(t.TempDir(), "policy")
	bin := policyBinary(t, policyDir, true)
	out := filepath.Join(t.TempDir(), "out.json")

	// Owner A's key is in the machine trust bundle, owner B's is not.
	a, b := newEnv(t, bin), newEnv(t, bin)
	a.extra = []string{helperEnv + "=1", "E2E_OUT=" + out}
	fpA, fpB := a.keygen(), b.keygen()
	idA, _ := a.issue()
	_, tokenB := b.issue()
	v1A := signV1(t, a, fpA)
	pubA, err := os.ReadFile(filepath.Join(a.home, "keys", fpA[:12]+".pub"))
	if err != nil {
		t.Fatal(err)
	}
	pubB := filepath.Join(b.home, "keys", fpB[:12]+".pub")

	// Without policy.json there is no machine policy: user trust applies.
	a.mustDo("trust", pubB)
	a.mustDo("verify", tokenB)
	a.mustDo("verify", v1A)

	writeFile(t, filepath.Join(policyDir, "trusted", "owner-a.pub"), string(pubA))
	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1}`)

	if v := a.mustDo("verify", idA); !strings.Contains(v, "machine policy "+policyDir) {
		t.Fatalf("verify does not name the machine policy:\n%s", v)
	}
	// The user's trust of B and --pub have no effect.
	if _, errs, code := a.do("verify", tokenB); code != 1 || !strings.Contains(errs, "not trusted") {
		t.Fatalf("user-trusted key under policy: code %d, stderr %q", code, errs)
	}
	if _, errs, code := a.do("verify", "--pub", pubB, tokenB); code != 1 || !strings.Contains(errs, "--pub is not allowed") {
		t.Fatalf("--pub under policy: code %d, stderr %q", code, errs)
	}
	if _, errs, code := a.do("run", "--tag", tokenB, "--", selfExe(t)); code != 125 || exists(out) {
		t.Fatalf("run with a key outside the bundle: code %d, stderr %q", code, errs)
	}
	if _, errs, _ := a.do("trust", pubB); !strings.Contains(errs, "machine policy") {
		t.Fatalf("trust does not warn about the machine policy: %q", errs)
	}
	// A format 1 tag still verifies by default ...
	a.mustDo("verify", v1A)
	a.mustDo("run", "--tag", idA, "--", selfExe(t))
	if !exists(out) {
		t.Fatal("agent did not run under a trusted tag")
	}
	// ... and is refused under min_version 2.
	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1, "min_version": 2}`)
	if _, errs, code := a.do("verify", v1A); code != 1 || !strings.Contains(errs, "version") {
		t.Fatalf("v1 tag under min_version 2: code %d, stderr %q", code, errs)
	}
	a.mustDo("verify", idA)

	// require_revocations fails closed without a list, and with a stale one.
	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1, "require_revocations": {"max_age": "3s"}}`)
	if _, errs, code := a.do("run", "--tag", idA, "--", selfExe(t)); code != 125 || !strings.Contains(errs, "no revocation list") {
		t.Fatalf("run without a revocation list: code %d, stderr %q", code, errs)
	}
	list := filepath.Join(policyDir, "revocations", "owner-a.rl")
	if err := os.MkdirAll(filepath.Dir(list), 0o755); err != nil {
		t.Fatal(err)
	}
	runWhileFresh(t, a, list, idA, "more than 3s ago")
	time.Sleep(4 * time.Second)
	if _, errs, code := a.do("run", "--tag", idA, "--", selfExe(t)); code != 125 || !strings.Contains(errs, "more than 3s ago") {
		t.Fatalf("run with a stale revocation list: code %d, stderr %q", code, errs)
	}
	runWhileFresh(t, a, list, idA, "more than 3s ago")
	if out := a.mustDo("list", "--tags"); !strings.Contains(out, "valid") {
		t.Fatalf("list --tags under policy:\n%s", out)
	}
}

// A policy directory that a non-administrator can change is refused, not
// ignored: otherwise any user could edit the machine's trust.
func TestMachinePolicyMustBeAdminOwned(t *testing.T) {
	if runtime.GOOS != "windows" && os.Geteuid() == 0 {
		t.Skip("running as root: the test directory is admin-owned")
	}
	policyDir := filepath.Join(t.TempDir(), "policy")
	writeFile(t, filepath.Join(policyDir, "policy.json"), `{"v": 1}`)
	e := newEnv(t, policyBinary(t, policyDir, false))
	e.keygen()
	id, _ := e.issue()
	if _, errs, code := e.do("verify", id); code != 1 || !strings.Contains(errs, "machine policy: "+policyDir) {
		t.Fatalf("user-owned policy directory: code %d, stderr %q", code, errs)
	}
	if _, errs, code := e.do("run", "--tag", id, "--", selfExe(t)); code != 125 || !strings.Contains(errs, "machine policy") {
		t.Fatalf("run with a user-owned policy directory: code %d, stderr %q", code, errs)
	}
}

// runWhileFresh refreshes the revocation list at list and runs the tag. A list
// is fresh for a few seconds only, and a loaded CI runner can take longer than
// that between the two commands; when the run is refused for that reason alone
// (staleMsg), it refreshes and tries again, up to five times, instead of
// failing on the runner. Any other refusal fails at once.
func runWhileFresh(t *testing.T, a *env, list, id, staleMsg string) {
	t.Helper()
	for attempt := 0; ; attempt++ {
		a.mustDo("revoke", "--refresh", "--out", list)
		_, errs, code := a.do("run", "--tag", id, "--", selfExe(t))
		if code == 0 {
			return
		}
		if attempt == 4 || !strings.Contains(errs, staleMsg) {
			t.Fatalf("run right after a refresh: code %d, stderr %q", code, errs)
		}
	}
}
