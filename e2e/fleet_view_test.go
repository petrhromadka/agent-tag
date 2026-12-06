package e2e

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/fleet/synth"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

var fleetStart = time.Now().UTC().Truncate(time.Hour)

func fleetSpec(name string, class fleet.Class, pid int) synth.Spec {
	s := synth.Spec{Name: name, Class: class, PID: pid, Start: fleetStart.AddDate(0, 0, -20).Add(time.Duration(pid) * time.Second)}
	switch class {
	case fleet.Mine, fleet.Verified:
		s.Owner, s.TagID = "acme", "agt2_acme"+name
	case fleet.Other:
		s.Owner, s.TagID = "partner-co", "agt2_partner"+name
	case fleet.Invalid:
		s.Owner, s.TagID, s.Reason = "acme", "agt2_acme"+name, "revoked"
	}
	return s
}

// TestFleetView follows a security team that has every host write a snapshot into one directory and reads the
// fleet from it: 'snapshot' writes a timestamped, host-named file with a stable device id; the dashboard counts
// a host that was renamed once; "what changed" lists exactly what the files changed; and 'report --compare'
// writes the same diff into the Markdown and the HTML report.
func TestFleetView(t *testing.T) {
	bin := buildBinary(t)
	e := newEnv(t, bin)
	dir := t.TempDir()

	// 1. This machine writes a snapshot, twice under two names: one host.
	out, _, code := e.do("snapshot", "--out", dir, "--device-id", "ht1:this-machine", "--json")
	if code != 0 {
		t.Fatalf("snapshot exited %d: %s", code, out)
	}
	var written struct {
		Path     string `json:"path"`
		Time     string `json:"time"`
		Host     string `json:"host"`
		DeviceID string `json:"device_id"`
		Source   string `json:"device_id_source"`
	}
	if err := json.Unmarshal([]byte(out), &written); err != nil {
		t.Fatalf("snapshot --json: %v\n%s", err, out)
	}
	if written.DeviceID != "ht1:this-machine" || written.Source != "flag" || !strings.HasPrefix(written.Path, dir) {
		t.Errorf("snapshot = %+v", written)
	}
	if !regexp.MustCompile(`\.\d{8}T\d{6}Z\.json$`).MatchString(written.Path) {
		t.Errorf("the file name %q has no UTC timestamp", written.Path)
	}
	data, err := os.ReadFile(written.Path)
	if err != nil {
		t.Fatal(err)
	}
	var rep reconcile.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Snapshot == nil || rep.Snapshot.DeviceID != "ht1:this-machine" || rep.Snapshot.Host != written.Host {
		t.Fatalf("snapshot member: %+v", rep.Snapshot)
	}
	for _, r := range rep.Processes {
		if r.DeviceID != "ht1:this-machine" {
			t.Fatalf("a row without the device id: %+v", r)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*", ".snapshot-*")); len(left) != 0 {
		t.Errorf("temporary files left behind: %v", left)
	}
	time.Sleep(1100 * time.Millisecond) // the file name has a second's resolution
	if _, _, code := e.do("snapshot", "--out", dir, "--device-id", "ht1:this-machine", "--host", "renamed-laptop"); code != 0 {
		t.Fatalf("second snapshot exited %d", code)
	}
	if _, _, code := e.do("snapshot"); code != 2 {
		t.Errorf("snapshot without --out exited %d, want 2", code)
	}

	// 2. A fleet of hosts with known changes between 7 days ago and now.
	old, now := fleetStart.AddDate(0, 0, -7), fleetStart.Add(-30*time.Minute)
	snap := func(host, id string, at time.Time, as ...synth.Spec) {
		t.Helper()
		if _, err := synth.WriteSnapshot(dir, synth.Snap{Host: host, DeviceID: id, At: at, Agents: as}); err != nil {
			t.Fatal(err)
		}
	}
	snap("sloppy", "ht1:2", old, fleetSpec("cursor", fleet.Untagged, 20))
	snap("sloppy", "ht1:2", now, fleetSpec("cursor", fleet.Mine, 20), fleetSpec("aider", fleet.Untagged, 30))
	snap("shared", "ht1:3", old, fleetSpec("claude-code", fleet.Mine, 10))
	snap("shared", "ht1:3", now, fleetSpec("claude-code", fleet.Mine, 10), fleetSpec("codex-cli", fleet.Other, 40))
	snap("broken", "ht1:4", old, fleetSpec("claude-code", fleet.Mine, 50))
	snap("broken", "ht1:4", now, fleetSpec("claude-code", fleet.Invalid, 50))
	snap("gone", "ht1:5", old, fleetSpec("claude-code", fleet.Mine, 10))
	snap("old-name", "ht1:6", old, fleetSpec("claude-code", fleet.Mine, 10))
	snap("new-name", "ht1:6", now, fleetSpec("claude-code", fleet.Mine, 10))

	// 3. The dashboard reads the directory.
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("fleet-e2e-token-0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := e.cmd("dashboard", "--listen", "127.0.0.1:0", "--token-file", tokenFile, "--fleet", dir)
	outb, errb := &lockedBuffer{}, &lockedBuffer{}
	c.Stdout, c.Stderr = outb, errb
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = c.Wait(); close(exited) }()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = c.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("dashboard stdout:\n%s\nstderr:\n%s", outb.String(), errb.String())
		}
	})
	var base string
	waitFor(t, "the dashboard to print its URL", func() bool {
		if m := regexp.MustCompile(`Open\s+http://(127\.0\.0\.1:\d+)/`).FindStringSubmatch(outb.String()); m != nil {
			base = "http://" + m[1]
			return true
		}
		return false
	})
	if !strings.Contains(outb.String(), "Fleet        "+dir) {
		t.Errorf("startup output does not name the fleet directory:\n%s", outb.String())
	}
	client := &http.Client{Timeout: 30 * time.Second}
	getJSON := func(path string, v any) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, base+path, nil)
		req.Header.Set("Authorization", "Bearer fleet-e2e-token-0123456789abcdef")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		if res.StatusCode == http.StatusOK {
			if err := json.Unmarshal(body, v); err != nil {
				t.Fatalf("GET %s: %v\n%s", path, err, body)
			}
		}
		return res.StatusCode
	}
	var over fleet.Overview
	if getJSON("/api/fleet", &over) != 200 {
		t.Fatal("GET /api/fleet failed")
	}
	// this machine (renamed once), sloppy, shared, broken, new-name (old-name is the same host), and gone, which is silent.
	if over.Hosts.Total != 6 || over.Hosts.Silent != 1 || over.Reports != 11 {
		t.Errorf("hosts %+v, reports %d: want 6 hosts (1 silent) from 11 reports, the renamed ones counted once", over.Hosts, over.Reports)
	}
	var hosts struct{ Hosts []fleet.HostRow }
	getJSON("/api/fleet/hosts", &hosts)
	seen := map[string]fleet.HostRow{}
	for _, r := range hosts.Hosts {
		seen[r.DeviceID] = r
	}
	if r := seen["ht1:this-machine"]; r.Name != "renamed-laptop" || len(r.Aliases) != 1 || r.Aliases[0] != written.Host || r.Snapshots != 2 {
		t.Errorf("this machine = %+v, want renamed-laptop, once, formerly %q", r, written.Host)
	}

	from := old.Add(time.Hour).Format("2006-01-02")
	var diff fleet.Diff
	if getJSON("/api/fleet/changes?from="+from+"&to=latest", &diff) != 200 {
		t.Fatal("GET /api/fleet/changes failed")
	}
	list := func(cs []fleet.Change) string {
		var o []string
		for _, c := range cs {
			if c.Host == "renamed-laptop" {
				continue // this machine: whatever really runs on it
			}
			o = append(o, c.Host+"/"+c.Agent)
		}
		return strings.Join(o, ",")
	}
	var silentNames, addedNames []string
	for _, h := range diff.WentSilent {
		silentNames = append(silentNames, h.Name)
	}
	for _, h := range diff.AddedHosts {
		addedNames = append(addedNames, h.Name)
	}
	silent, added := strings.Join(silentNames, ","), strings.Join(addedNames, ",")
	if list(diff.NewUntagged) != "sloppy/aider" || list(diff.ResolvedUntagged) != "sloppy/cursor" || list(diff.NewForeign) != "shared/codex-cli" ||
		list(diff.NowFailing) != "broken/claude-code" || silent != "gone" || len(diff.StoppedFailing) != 0 {
		t.Errorf("changes: untagged %q resolved %q foreign %q failing %q silent %q", list(diff.NewUntagged), list(diff.ResolvedUntagged), list(diff.NewForeign), list(diff.NowFailing), silent)
	}
	if !strings.Contains(added, "renamed-laptop") || strings.Contains(added, "new-name") {
		t.Errorf("new hosts %q: the renamed host is not new, this machine is", added)
	}

	// 4. 'report --compare' writes the same diff into the Markdown and HTML reports.
	if runtime.GOOS == "windows" {
		t.Skip("the report check below is the same on every system")
	}
	oldFile, newFile := filepath.Join(t.TempDir(), "old.json"), filepath.Join(t.TempDir(), "new.json")
	mk := func(path string, s synth.Snap) {
		b, _ := json.Marshal(synth.Report(s))
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk(oldFile, synth.Snap{Host: "build-1", DeviceID: "ht1:b1", At: old, Agents: []synth.Spec{fleetSpec("cursor", fleet.Untagged, 20), fleetSpec("claude-code", fleet.Mine, 10)}})
	mk(newFile, synth.Snap{Host: "ci-runner", DeviceID: "ht1:b1", At: now, Agents: []synth.Spec{fleetSpec("cursor", fleet.Mine, 20), fleetSpec("aider", fleet.Untagged, 30), fleetSpec("claude-code", fleet.Invalid, 10)}})
	md := e.mustDo("report", "--compare", oldFile, newFile, "--md", "-")
	for _, want := range []string{"## What changed", "Tags that started failing (1)", "New untagged agents (1)", "Untagged agents that are gone or tagged now (1)", "ci-runner", "aider"} {
		if !strings.Contains(md, want) {
			t.Errorf("the Markdown report lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "went silent") && !strings.Contains(md, "Nothing changed") && strings.Contains(md, "Hosts that went silent") {
		t.Errorf("a host renamed between the two files is not silent:\n%s", md)
	}
	if strings.Contains(md, "New hosts") {
		t.Errorf("a host renamed between the two files is not new:\n%s", md)
	}
	htmlOut := e.mustDo("report", "--compare", oldFile, newFile, "--format", "html")
	if !strings.Contains(htmlOut, `id="changes"`) || !strings.Contains(htmlOut, "What changed") {
		t.Errorf("the HTML report has no changes section")
	}
	// A directory of snapshots is compared by the newest report of each host.
	md = e.mustDo("report", "--compare", dir, newFile, "--md", "-")
	if !strings.Contains(md, "## What changed") {
		t.Errorf("--compare with a directory gave no changes section:\n%.400s", md)
	}
	if _, _, code := e.do("report", "--compare", filepath.Join(t.TempDir(), "missing.json"), newFile); code == 0 {
		t.Errorf("--compare with a missing file succeeded")
	}
}
