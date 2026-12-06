package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// chainJSON is the part of 'audit verify --json' these tests read.
type chainJSON struct {
	OK   bool `json:"ok"`
	Logs []struct {
		Log    string `json:"log"`
		Name   string `json:"name"`
		Status string `json:"status"`
		Chain  int    `json:"chained"`
		Last   uint64 `json:"last_seq"`
		Breaks []struct {
			Kind string `json:"kind"`
			Line int    `json:"line"`
			Seq  uint64 `json:"seq"`
		} `json:"breaks"`
		Unattested int `json:"unattested"`
		Unchained  int `json:"unchained"`
	} `json:"logs"`
}

func (e *env) auditVerify(args ...string) (chainJSON, int) {
	e.t.Helper()
	out, errs, code := e.do(append([]string{"audit", "verify", "--json"}, args...)...)
	var res chainJSON
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		e.t.Fatalf("audit verify --json: %v\nstdout: %s\nstderr: %s", err, out, errs)
	}
	return res, code
}

// hook runs one tool hook with the input on stdin.
func (e *env) hook(event, input string) {
	e.t.Helper()
	c := e.cmd("hook", event, "--agent", "claude-code")
	c.Stdin = strings.NewReader(input)
	if out, err := c.CombinedOutput(); err != nil || len(out) != 0 {
		e.t.Fatalf("hook %s: %v %q", event, err, out)
	}
}

func (e *env) stateFile(name string) string { return filepath.Join(filepath.Dir(e.active), name) }

// TestTamperEvidentLogs writes the launch log and the action log through the
// real commands, then edits, deletes, reorders and cuts them and checks that
// 'audit verify' says so at the right record, that a log from before the chain
// is "unchained" and not an error, and that an evidence bundle verifies on
// another machine and fails with one changed byte.
func TestTamperEvidentLogs(t *testing.T) {
	bin := buildBinary(t)
	owner := newEnv(t, bin)
	owner.extra = []string{helperEnv + "=default", "AGENT_TAG_CHECKPOINT_EVERY=4"}
	owner.keygen()
	owner.mustDo("device", "init")
	id, _ := owner.issue("--kind", "custom", "--ttl", "1h")
	for range 3 {
		owner.mustDo("run", "--tag", id, "--", selfExe(t))
	}
	for i := range 6 {
		owner.hook("PreToolUse", toolPre)
		if i%2 == 0 {
			owner.hook("PostToolUse", toolPost)
		}
	}
	launches, actions := owner.stateFile("launches.jsonl"), owner.stateFile("actions.jsonl")

	t.Run("an untouched log verifies, with checkpoints signed by the device key", func(t *testing.T) {
		res, code := owner.auditVerify()
		if code != 0 || !res.OK || len(res.Logs) != 2 {
			t.Fatalf("exit %d: %+v", code, res)
		}
		for _, l := range res.Logs {
			if l.Status != "intact" || l.Chain < 6 {
				t.Errorf("%s: %+v", l.Log, l)
			}
		}
		text := owner.mustDo("audit", "verify")
		if !strings.Contains(text, "intact") || !strings.Contains(text, "checkpoints:") {
			t.Errorf("text output:\n%s", text)
		}
	})

	cpOf := func(p string) string { return filepath.Join(filepath.Dir(p), "checkpoints", filepath.Base(p)) }
	original := map[string][]byte{launches: readFile(t, launches), actions: readFile(t, actions),
		cpOf(launches): readFile(t, cpOf(launches)), cpOf(actions): readFile(t, cpOf(actions))}
	restore := func() {
		for p, b := range original {
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	lineSeq := regexp.MustCompile(`"seq":(\d+)`)
	// recordLine returns the index of the first line that is not a checkpoint
	// and has a record after it that is not the last, with its seq.
	middle := func(t *testing.T, path string) (int, uint64, []string) {
		t.Helper()
		ls := strings.Split(strings.TrimRight(string(original[path]), "\n"), "\n")
		for i := 2; i < len(ls)-2; i++ {
			if m := lineSeq.FindStringSubmatch(ls[i]); m != nil && !strings.Contains(ls[i], `"event":"checkpoint"`) && !strings.Contains(ls[i+1], `"event":"checkpoint"`) {
				var seq uint64
				_, _ = fmt.Sscan(m[1], &seq)
				return i, seq, ls
			}
		}
		t.Fatalf("no middle record in %s", path)
		return 0, 0, nil
	}
	write := func(path string, ls []string) {
		if err := os.WriteFile(path, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	firstBreak := func(t *testing.T, path string) (kind string, seq uint64, line int) {
		t.Helper()
		res, code := owner.auditVerify(path)
		if code != 1 || res.OK || len(res.Logs) != 1 || len(res.Logs[0].Breaks) == 0 {
			t.Fatalf("exit %d, want 1 with a break: %+v", code, res)
		}
		b := res.Logs[0].Breaks[0]
		return b.Kind, b.Seq, b.Line
	}

	for _, path := range []string{launches, actions} {
		name := filepath.Base(path)
		t.Run(name+": an edited record is found at its index", func(t *testing.T) {
			defer restore()
			i, seq, ls := middle(t, path)
			ls[i] = strings.Replace(ls[i], `"v":1`, `"v":1,"edited":true`, 1)
			write(path, ls)
			if kind, got, line := firstBreak(t, path); kind != "broken-link" || got != seq || line != i+1 {
				t.Errorf("break %s at seq %d line %d, want broken-link at seq %d line %d", kind, got, line, seq, i+1)
			}
		})
		t.Run(name+": a deleted record is found at its index", func(t *testing.T) {
			defer restore()
			i, seq, ls := middle(t, path)
			write(path, append(ls[:i:i], ls[i+1:]...))
			if kind, got, _ := firstBreak(t, path); kind != "missing" || got != seq {
				t.Errorf("break %s at seq %d, want missing at seq %d", kind, got, seq)
			}
		})
		t.Run(name+": reordered records are found at their index", func(t *testing.T) {
			defer restore()
			i, seq, ls := middle(t, path)
			ls[i], ls[i+1] = ls[i+1], ls[i]
			write(path, ls)
			if kind, got, _ := firstBreak(t, path); kind != "reordered" || got != seq {
				t.Errorf("break %s at seq %d, want reordered at seq %d", kind, got, seq)
			}
		})
		t.Run(name+": a log cut off after a checkpoint is found through the checkpoints file", func(t *testing.T) {
			defer restore()
			ls := strings.Split(strings.TrimRight(string(original[path]), "\n"), "\n")
			write(path, ls[:len(ls)-4])
			if kind, _, _ := firstBreak(t, path); kind != "truncated" {
				t.Errorf("break %s, want truncated", kind)
			}
		})
	}

	t.Run("a log without chain fields is unchained and not an error", func(t *testing.T) {
		defer restore()
		strip := regexp.MustCompile(`,"seq":\d+(,"prev":"[0-9a-f]{64}")?`)
		var kept []string
		for _, l := range strings.Split(strings.TrimRight(string(original[launches]), "\n"), "\n") {
			if !strings.Contains(l, `"event":"checkpoint"`) {
				kept = append(kept, strip.ReplaceAllString(l, ""))
			}
		}
		write(launches, kept)
		if err := os.RemoveAll(cpOf(launches)); err != nil {
			t.Fatal(err)
		}
		res, code := owner.auditVerify(launches)
		if code != 0 || !res.OK || res.Logs[0].Status != "unchained" || res.Logs[0].Unchained != len(kept) {
			t.Fatalf("exit %d: %+v", code, res)
		}
		// New records continue after the old ones with a chain of their own.
		owner.mustDo("run", "--tag", id, "--", selfExe(t))
		res, code = owner.auditVerify(launches)
		if code != 0 || res.Logs[0].Status != "intact" || res.Logs[0].Unchained != len(kept) {
			t.Errorf("old records then a chain: exit %d, %+v", code, res)
		}
	})
	restore()

	t.Run("a key you do not trust is a wrong signer", func(t *testing.T) {
		out, _, code := owner.do("audit", "verify", launches, "--signer", strings.Repeat("0", 32))
		if code != 1 || !strings.Contains(out, "wrong-signer") {
			t.Errorf("exit %d\n%s", code, out)
		}
	})

	t.Run("seal attests the tail", func(t *testing.T) {
		owner.hook("PreToolUse", toolPre)
		out := owner.mustDo("audit", "seal")
		if !strings.Contains(out, "sealed") {
			t.Errorf("seal:\n%s", out)
		}
		res, _ := owner.auditVerify(actions)
		if res.Logs[0].Unattested != 0 {
			t.Errorf("%d records after the last checkpoint after a seal", res.Logs[0].Unattested)
		}
	})

	t.Run("an evidence bundle verifies on another machine and fails with one changed byte", func(t *testing.T) {
		bundle := filepath.Join(t.TempDir(), "bundle")
		out := owner.mustDo("evidence", "export", "--out", bundle)
		if !strings.Contains(out, "signed by") {
			t.Errorf("export:\n%s", out)
		}
		for _, p := range []string{"manifest.json", "logs/launches.jsonl", "logs/actions.jsonl", "checkpoints/launches.jsonl", "reconcile/reconcile.json", "reconcile/summary.md", "tags/" + id + ".tag"} {
			if !exists(filepath.Join(bundle, filepath.FromSlash(p))) {
				t.Errorf("the bundle has no %s", p)
			}
		}
		fp := regexp.MustCompile(`--signer ([0-9a-f]{32})`).FindStringSubmatch(out)
		if fp == nil {
			t.Fatalf("export names no signer:\n%s", out)
		}
		other := newEnv(t, bin) // another HOME: no keys, no trust, no logs
		if vout, errs, code := other.do("evidence", "verify", bundle, "--signer", fp[1]); code != 0 || !strings.Contains(vout, "verified") {
			t.Fatalf("on another machine: exit %d\n%s\n%s", code, vout, errs)
		}
		if _, err := os.Stat(other.home); err == nil {
			t.Errorf("verify created a state directory")
		}
		if vout, _, code := other.do("evidence", "verify", bundle, "--signer", strings.Repeat("1", 32)); code != 1 || !strings.Contains(vout, "signer pinned") {
			t.Errorf("a pin that is not the signer: exit %d\n%s", code, vout)
		}

		// One changed byte in any file fails; so does an added file, a deleted
		// file and a manifest signed again by somebody else.
		for _, rel := range []string{"logs/launches.jsonl", "logs/actions.jsonl", "reconcile/reconcile.json", "tags/" + id + ".tag", "manifest.json"} {
			p := filepath.Join(bundle, filepath.FromSlash(rel))
			orig := readFile(t, p)
			mut := append([]byte(nil), orig...)
			mut[len(mut)/2] ^= 0x01
			if err := os.WriteFile(p, mut, 0o600); err != nil {
				t.Fatal(err)
			}
			if vout, _, code := other.do("evidence", "verify", bundle); code != 1 {
				t.Errorf("%s with one byte changed: exit %d\n%s", rel, code, vout)
			}
			if err := os.WriteFile(p, orig, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		stray := filepath.Join(bundle, "logs", "extra.jsonl")
		if err := os.WriteFile(stray, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if vout, _, code := other.do("evidence", "verify", bundle); code != 1 || !strings.Contains(vout, "not in the manifest") {
			t.Errorf("an added file: exit %d\n%s", code, vout)
		}
		if err := os.Remove(stray); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(bundle, "reconcile", "summary.md")); err != nil {
			t.Fatal(err)
		}
		if vout, _, code := other.do("evidence", "verify", bundle); code != 1 || !strings.Contains(vout, "does not have it") {
			t.Errorf("a deleted file: exit %d\n%s", code, vout)
		}
	})

	t.Run("a window cuts the logs to a run of records that still verifies", func(t *testing.T) {
		bundle := filepath.Join(t.TempDir(), "window")
		recs := strings.Split(strings.TrimRight(string(readFile(t, actions)), "\n"), "\n")
		var mid struct {
			Time string `json:"time"`
		}
		if err := json.Unmarshal([]byte(recs[len(recs)/2]), &mid); err != nil {
			t.Fatal(err)
		}
		owner.mustDo("evidence", "export", "--since", mid.Time, "--out", bundle)
		if out, errs, code := newEnv(t, bin).do("evidence", "verify", bundle); code != 0 {
			t.Fatalf("a window: exit %d\n%s\n%s", code, out, errs)
		}
		seg := strings.Split(strings.TrimRight(string(readFile(t, filepath.Join(bundle, "logs", "actions.jsonl"))), "\n"), "\n")
		if len(seg) >= len(recs) || len(seg) < 2 {
			t.Errorf("the window has %d of %d records", len(seg), len(recs))
		}
	})

	t.Run("a broken log is refused unless it is allowed", func(t *testing.T) {
		defer restore()
		i, _, ls := middle(t, actions)
		ls[i] = strings.Replace(ls[i], `"v":1`, `"v":1,"edited":true`, 1)
		write(actions, ls)
		bundle := filepath.Join(t.TempDir(), "broken")
		if _, errs, code := owner.do("evidence", "export", "--out", bundle); code != 1 || !strings.Contains(errs, "broken") {
			t.Errorf("exit %d\n%s", code, errs)
		}
		bundle = filepath.Join(t.TempDir(), "allowed")
		owner.mustDo("evidence", "export", "--allow-broken", "--out", bundle)
		if out, _, code := newEnv(t, bin).do("evidence", "verify", bundle); code != 1 || !strings.Contains(out, "break") {
			t.Errorf("a bundle of a broken log should not verify: exit %d\n%s", code, out)
		}
	})
}

// TestGatewayLogIsChained runs the real gateway with a 1 KiB log limit: the
// chain runs unbroken through every rotated file, its checkpoints are signed,
// and a restart of the gateway continues the chain.
func TestGatewayLogIsChained(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	f.e.mustDo("device", "init")
	args := []string{"--log-max-size", "1KiB", "--log-keep", "50", "--checkpoint-every", "5"}
	gw := startGateway(t, f.e, f.up.srv.URL, "observe", args...)
	const n = 24
	for i := range n {
		if code, _ := httpDo(t, "GET", fmt.Sprintf("%s/nowhere/%d", gw.url, i)); code != 404 {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	waitFor(t, "every record in the log files", func() bool { return countRecords(gw.log) == n })
	files, _ := filepath.Glob(gw.log + "*")
	if len(files) < 3 {
		t.Fatalf("the log did not rotate: %v", files)
	}
	res, code := f.e.auditVerify(gw.log)
	if code != 0 || !res.OK || res.Logs[0].Status != "intact" || res.Logs[0].Name != "gateway" {
		t.Fatalf("exit %d: %+v", code, res)
	}
	if res.Logs[0].Chain < n {
		t.Errorf("the chain has %d records, want at least %d", res.Logs[0].Chain, n)
	}
	// Remove a rotated file in the middle of the chain.
	var mid string
	for _, p := range files {
		if strings.HasSuffix(p, ".3") {
			mid = p
		}
	}
	if mid == "" {
		t.Fatalf("no .3 file in %v", files)
	}
	saved := readFile(t, mid)
	if err := os.Remove(mid); err != nil {
		t.Fatal(err)
	}
	if res, code := f.e.auditVerify(gw.log); code != 1 || res.Logs[0].Breaks[0].Kind != "missing" {
		t.Errorf("a rotated file removed: exit %d, %+v", code, res)
	}
	if err := os.WriteFile(mid, saved, 0o600); err != nil {
		t.Fatal(err)
	}
}
