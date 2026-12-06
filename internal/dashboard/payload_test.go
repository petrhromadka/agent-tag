package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// ---- scan grouping and the process tree ----

func row(pid int, role, name string, parent int) reconcile.Row {
	r := reconcile.Row{Device: "d", PID: pid, Start: "t" + strconv.Itoa(pid), Role: role, Name: name}
	if role == reconcile.RoleAgent {
		r.Verdict = reconcile.Untagged
	}
	if role == reconcile.RoleDescendant {
		r.AgentProcess = &reconcile.ProcRef{PID: parent, Start: "t" + strconv.Itoa(parent)}
	}
	return r
}

func TestGroupOrdersTheProcessTreeDepthFirst(t *testing.T) {
	rep := &reconcile.Report{Processes: []reconcile.Row{
		row(100, reconcile.RoleAgent, "claude", 0),
		// Listed out of order on purpose.
		row(130, reconcile.RoleDescendant, "c", 100), row(110, reconcile.RoleDescendant, "a", 100),
		row(112, reconcile.RoleDescendant, "a2", 100), row(111, reconcile.RoleDescendant, "a1", 100),
		row(120, reconcile.RoleDescendant, "b", 100),
		// A second agent and its own process, which must not mix in.
		row(200, reconcile.RoleAgent, "codex", 0), row(210, reconcile.RoleDescendant, "x", 200),
		// A process of an agent that is not in the report is dropped; one whose
		// parent is unknown is listed flat at the end.
		row(300, reconcile.RoleDescendant, "ghost", 999), row(140, reconcile.RoleDescendant, "orphan", 100),
		// A launcher that started nothing visible is a launcher; one that did is not.
		{Device: "d", PID: 50, Start: "t50", Role: reconcile.RoleLauncher, Name: "agent-tag"},
		{Device: "d", PID: 51, Start: "t51", Role: reconcile.RoleLauncher, Name: "agent-tag", AgentProcess: &reconcile.ProcRef{PID: 100, Start: "t100"}},
	}}
	ppid := map[int]int{110: 100, 120: 100, 130: 100, 111: 110, 112: 110, 210: 200, 140: 7777}
	agents, launchers := Group(rep, ppid)
	if len(agents) != 2 || agents[0].PID != 100 || agents[1].PID != 200 {
		t.Fatalf("agents = %+v, want 100 then 200 in the order of the report", agents)
	}
	if len(launchers) != 1 || launchers[0].PID != 50 {
		t.Errorf("launchers = %+v, want only the one whose process is not shown", launchers)
	}
	type node struct {
		pid, depth int
	}
	var got []node
	for _, c := range agents[0].Children {
		got = append(got, node{c.PID, c.Depth})
	}
	want := []node{{110, 0}, {111, 1}, {112, 1}, {120, 0}, {130, 0}, {140, 0}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("tree of 100 = %v, want %v (depth first, siblings by pid, unknown parents last)", got, want)
	}
	if len(agents[1].Children) != 1 || agents[1].Children[0].PID != 210 {
		t.Errorf("tree of 200 = %+v", agents[1].Children)
	}
}

func TestGroupSurvivesCyclesDeepChainsAndReusedPids(t *testing.T) {
	// A snapshot whose parent links loop (ppid values of a process table
	// read while processes die), and a chain far deeper than the page draws.
	rep := &reconcile.Report{Processes: []reconcile.Row{row(1, reconcile.RoleAgent, "claude", 0)}}
	ppid := map[int]int{}
	const chain = 200
	for i := range chain {
		pid := 1000 + i
		rep.Processes = append(rep.Processes, row(pid, reconcile.RoleDescendant, "p", 1))
		ppid[pid] = pid - 1
	}
	ppid[1000] = 1
	rep.Processes = append(rep.Processes, row(5000, reconcile.RoleDescendant, "loop-a", 1), row(5001, reconcile.RoleDescendant, "loop-b", 1))
	ppid[5000], ppid[5001] = 5001, 5000
	rep.Processes = append(rep.Processes, row(6000, reconcile.RoleDescendant, "self", 1))
	ppid[6000] = 6000

	done := make(chan []Agent, 1)
	go func() { a, _ := Group(rep, ppid); done <- a }()
	select {
	case agents := <-done:
		kids := agents[0].Children
		if len(kids) != chain+3 {
			t.Fatalf("%d processes listed, want %d: every process exactly once", len(kids), chain+3)
		}
		seen := map[int]bool{}
		for _, k := range kids {
			if seen[k.PID] {
				t.Errorf("process %d listed twice", k.PID)
			}
			seen[k.PID] = true
			if k.Depth > 32 {
				t.Errorf("process %d at depth %d: the tree is capped", k.PID, k.Depth)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Group did not return on a cyclic process table")
	}

	// The same pid at another start time is another process.
	reused := &reconcile.Report{Processes: []reconcile.Row{
		{Device: "d", PID: 10, Start: "old", Role: reconcile.RoleAgent, Verdict: reconcile.Untagged},
		{Device: "d", PID: 10, Start: "new", Role: reconcile.RoleAgent, Verdict: reconcile.Untagged},
		{Device: "d", PID: 11, Start: "x", Role: reconcile.RoleDescendant, AgentProcess: &reconcile.ProcRef{PID: 10, Start: "new"}},
		{Device: "e", PID: 12, Start: "y", Role: reconcile.RoleDescendant, AgentProcess: &reconcile.ProcRef{PID: 10, Start: "new"}},
	}}
	agents, _ := Group(reused, nil)
	if len(agents[0].Children) != 0 || len(agents[1].Children) != 1 || agents[1].Children[0].PID != 11 {
		t.Errorf("reused pid: %+v / %+v, want the child under the start time it names and on the same device only", agents[0].Children, agents[1].Children)
	}

	// Nothing at all is an empty answer, not null.
	a, l := Group(&reconcile.Report{}, nil)
	if a == nil || l == nil || len(a) != 0 || len(l) != 0 {
		t.Errorf("empty report: %v %v, want empty non-nil slices", a, l)
	}
}

func TestScanPayloadShape(t *testing.T) {
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Counts: reconcile.Counts{Agents: 2, Mine: 1, Untagged: 1}, Processes: []reconcile.Row{
		{Device: "d", PID: 1, Start: "t1", Role: reconcile.RoleAgent, Verdict: reconcile.Verified, Mine: true, TagID: "agt2_a", Owner: "me", Launch: "run", Name: "claude"},
		{Device: "d", PID: 2, Start: "t2", Role: reconcile.RoleAgent, Verdict: reconcile.Untagged, Name: "codex"},
	}}
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		return &ScanResult{Time: time.Date(2026, 12, 1, 10, 0, 0, 0, time.FixedZone("x", 3600)), Device: "d", Report: rep, Notes: []string{"a note"}}, nil
	}})
	var raw map[string]json.RawMessage
	decode(t, get(t, s, "/api/scan", bearer), &raw)
	for _, k := range []string{"time", "device", "took_ms", "counts", "agents", "launchers", "problems", "notes"} {
		if _, ok := raw[k]; !ok {
			t.Errorf("scan payload lacks %q", k)
		}
	}
	for _, k := range []string{"stale", "stale_error"} {
		if _, ok := raw[k]; ok {
			t.Errorf("a current scan carries %q", k)
		}
	}
	for _, k := range []string{"launchers", "problems"} {
		if string(raw[k]) != "[]" {
			t.Errorf("%s = %s, want []", k, raw[k])
		}
	}
	if string(raw["time"]) != `"2026-12-01T09:00:00Z"` {
		t.Errorf("time = %s, want UTC", raw["time"])
	}
	var agents []map[string]any
	if err := json.Unmarshal(raw["agents"], &agents); err != nil || len(agents) != 2 {
		t.Fatalf("agents = %s", raw["agents"])
	}
	if agents[0]["verdict"] != "verified" || agents[0]["mine"] != true || agents[0]["tag_id"] != "agt2_a" || agents[0]["launch"] != "run" || agents[1]["verdict"] != "untagged" {
		t.Errorf("agents = %v", agents)
	}
	if _, ok := agents[0]["children"]; ok {
		t.Error("an agent that started nothing has a children member")
	}
}

// The enforcement state in the scan payload: an agent whose tag lapsed
// while it runs carries `enforce` with why and, once a watch acted, what it
// did; agents whose tag holds and untagged agents carry none.
func TestScanPayloadEnforcementState(t *testing.T) {
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Counts: reconcile.Counts{Agents: 5}, Processes: []reconcile.Row{
		{Device: "d", PID: 1, Start: "t1", Role: reconcile.RoleAgent, Verdict: reconcile.Verified, Mine: true, TagID: "agt2_a", Name: "claude", Lapse: "revoked", LapseAt: "2026-12-01T08:59:00Z"},
		{Device: "d", PID: 2, Start: "t2", Role: reconcile.RoleAgent, Verdict: reconcile.OtherOwner, TagID: "agt2_b", Name: "codex", Lapse: "expired", LapseAt: "2026-12-01T08:00:00Z"},
		{Device: "d", PID: 3, Start: "t3", Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid, Reason: "binding-mismatch:exe", Detail: "the tag allows another program", TagID: "agt2_c", Name: "evil"},
		{Device: "d", PID: 4, Start: "t4", Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid, Reason: "unknown-tag", TagID: "agt2_d", Name: "claude"},
		{Device: "d", PID: 5, Start: "t5", Role: reconcile.RoleAgent, Verdict: reconcile.Untagged, Name: "aider"},
	}}
	recs := map[int]launchlog.Record{
		1: {Event: launchlog.Enforced, Time: "2026-12-01T08:59:30Z", Reason: "revoked", Action: "report", Outcome: "reported", Detail: "the tag was revoked; report mode: the agent was not stopped"},
		3: {Event: launchlog.Enforced, Time: "2026-12-01T08:59:40Z", Reason: "binding-mismatch:exe", Action: "stop", Outcome: "denied", Detail: "not permitted to end process 3"},
	}
	s := newServer(t, Source{Scan: func(context.Context) (*ScanResult, error) {
		return &ScanResult{Time: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC), Device: "d", Report: rep, Enforced: recs}, nil
	}})
	var got struct {
		Agents []struct {
			PID     int          `json:"pid"`
			Lapse   string       `json:"lapse"`
			LapseAt string       `json:"lapse_at"`
			Enforce *Enforcement `json:"enforce"`
		} `json:"agents"`
	}
	decode(t, get(t, s, "/api/scan", bearer), &got)
	want := map[int]*Enforcement{
		1: {Reason: "revoked", Action: "report", Outcome: "reported", Time: "2026-12-01T08:59:30Z", Detail: "the tag was revoked; report mode: the agent was not stopped"},
		2: {Reason: "expired", Detail: "the tag expired at 2026-12-01T08:00:00Z, while the agent runs"},
		3: {Reason: "binding-mismatch:exe", Action: "stop", Outcome: "denied", Time: "2026-12-01T08:59:40Z", Detail: "not permitted to end process 3"},
		4: nil, // a claim that fails for another reason is reported by the scan, never enforced
		5: nil, // untagged agents are out of scope unless the machine policy says so
	}
	if len(got.Agents) != len(want) {
		t.Fatalf("%d agents, want %d", len(got.Agents), len(want))
	}
	for _, a := range got.Agents {
		if !reflect.DeepEqual(a.Enforce, want[a.PID]) {
			t.Errorf("pid %d: enforce = %+v, want %+v", a.PID, a.Enforce, want[a.PID])
		}
	}
	if a := got.Agents[0]; a.Lapse != "revoked" || a.LapseAt != "2026-12-01T08:59:00Z" {
		t.Errorf("the row of pid 1 carries lapse %q at %q, want revoked at 2026-12-01T08:59:00Z", a.Lapse, a.LapseAt)
	}
	var raw struct {
		Agents []map[string]any `json:"agents"`
	}
	decode(t, get(t, s, "/api/scan", bearer), &raw)
	for _, a := range raw.Agents[3:] {
		if _, ok := a["enforce"]; ok {
			t.Errorf("pid %v has an enforce member", a["pid"])
		}
	}
}

// ---- tags and revoked ----

func TestTagsAndRevokedPayloadFields(t *testing.T) {
	full := Tag{
		ID: "agt2_full", KID: "k", Owner: "O", Agent: "bot", Kind: "claude-code", Purpose: "p", Issued: "2026-12-01T00:00:00Z", Expires: "2026-12-02T00:00:00Z",
		Hosts: []string{"h1", "h2"}, Users: []string{"alice", "S-1-5-21"}, Exe: []string{"sha256:" + strings.Repeat("a", 64)}, Launch: []string{"run", "wrap"},
		Links: map[string]string{"entra_agent_id": "00000000-0000-0000-0000-00000000c0de"}, Status: "valid", Source: "store",
	}
	bare := Tag{ID: "agt2_bare", Owner: "O", Status: "expired", Source: "registry"}
	s := newServer(t, Source{
		Tags: func() ([]Tag, error) { return []Tag{full, bare}, nil },
		Revoked: func() ([]Revoked, error) {
			return []Revoked{{ID: "agt2_r", KID: "k", RevokedAt: "2026-12-01T00:00:00Z", Reason: "key leaked"}, {ID: "agt2_s"}}, nil
		},
	})
	var tags []map[string]any
	decode(t, get(t, s, "/api/tags", bearer), &tags)
	if len(tags) != 2 {
		t.Fatalf("tags = %v", tags)
	}
	for k, want := range map[string]any{
		"id": "agt2_full", "owner": "O", "agent": "bot", "kind": "claude-code", "status": "valid", "source": "store",
		"hosts": []any{"h1", "h2"}, "users": []any{"alice", "S-1-5-21"}, "launch": []any{"run", "wrap"},
		"exe": []any{"sha256:" + strings.Repeat("a", 64)}, "links": map[string]any{"entra_agent_id": "00000000-0000-0000-0000-00000000c0de"},
	} {
		if !reflect.DeepEqual(tags[0][k], want) {
			t.Errorf("tag.%s = %v, want %v", k, tags[0][k], want)
		}
	}
	for _, k := range []string{"hosts", "users", "exe", "launch", "links", "kind", "purpose"} {
		if _, ok := tags[1][k]; ok {
			t.Errorf("a tag without %s has the member", k)
		}
	}
	if tags[1]["status"] != "expired" || tags[1]["source"] != "registry" {
		t.Errorf("bare tag = %v", tags[1])
	}
	var revoked []Revoked
	decode(t, get(t, s, "/api/revoked", bearer), &revoked)
	if len(revoked) != 2 || revoked[0].Reason != "key leaked" || revoked[0].RevokedAt != "2026-12-01T00:00:00Z" || revoked[1].ID != "agt2_s" {
		t.Errorf("revoked = %+v", revoked)
	}
	// A failing source is a JSON error, and recovers.
	fail := true
	flaky := newServer(t, Source{Tags: func() ([]Tag, error) {
		if fail {
			return nil, os.ErrPermission
		}
		return []Tag{bare}, nil
	}})
	if w := get(t, flaky, "/api/tags", bearer); w.Code != 500 || !strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("failing tags = %d %s", w.Code, w.Body)
	}
	fail = false
	if w := get(t, flaky, "/api/tags", bearer); w.Code != 200 {
		t.Errorf("tags after the failure = %d (a failure must not be remembered)", w.Code)
	}
}

// ---- launches ----

func TestLaunchesLimitsRotationAndUnreadableLogs(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "launches.jsonl")
	var b strings.Builder
	for i := 1; i <= 600; i++ {
		fmt.Fprintf(&b, `{"v":1,"event":"launch","time":"2026-12-01T10:00:00Z","launch_id":"id%04d"}`+"\n", i)
	}
	write(t, log, b.String())
	s := newServer(t, Source{LaunchLog: log})
	var p LaunchesPayload
	decode(t, get(t, s, "/api/launches", bearer), &p)
	if len(p.Records) != defaultLaunches || p.Total != 600 || p.Records[0].LaunchID != "id0600" || p.Records[defaultLaunches-1].LaunchID != "id0101" || p.Path != log {
		t.Errorf("default limit: %d records of %d, first %s, last %s", len(p.Records), p.Total, p.Records[0].LaunchID, p.Records[len(p.Records)-1].LaunchID)
	}
	for q, want := range map[string]int{"limit=1": 200, fmt.Sprintf("limit=%d", maxLaunches): 200, fmt.Sprintf("limit=%d", maxLaunches+1): 400, "limit=-1": 400, "limit=1.5": 400, "limit=": 200, "limit=%20": 400} {
		if w := get(t, s, "/api/launches?"+q, bearer); w.Code != want {
			t.Errorf("?%s = %d, want %d", q, w.Code, want)
		}
	}

	// An empty or blank log, and a log of nothing but noise, give [] and not null.
	for name, content := range map[string]string{"empty": "", "blank": "\n\n  \n", "noise": "x\n{\n[]\n{\"v\":1}\n"} {
		path := filepath.Join(dir, name+".jsonl")
		write(t, path, content)
		w := get(t, newServer(t, Source{LaunchLog: path}), "/api/launches", bearer)
		var raw struct {
			Records json.RawMessage `json:"records"`
			Total   int             `json:"total"`
		}
		decode(t, w, &raw)
		if string(raw.Records) != "[]" || raw.Total != 0 {
			t.Errorf("%s log: records %s total %d, want [] and 0", name, raw.Records, raw.Total)
		}
	}

	// Windows line ends, a byte order mark and a last line without a newline.
	crlf := filepath.Join(dir, "crlf.jsonl")
	write(t, crlf, "\xef\xbb\xbf"+`{"v":1,"event":"launch","time":"t","launch_id":"a"}`+"\r\n"+`{"v":1,"event":"stop","time":"t","launch_id":"b"}`)
	decode(t, get(t, newServer(t, Source{LaunchLog: crlf}), "/api/launches", bearer), &p)
	if p.Total != 2 || p.Records[0].LaunchID != "b" {
		t.Errorf("crlf log = %+v", p)
	}

	// A log that cannot be read is an error to show, not a crash and not an
	// empty page that says nothing happened.
	for name, mk := range map[string]func() string{
		"a directory": func() string { return dir },
		"a rotated half that is a directory": func() string {
			path := filepath.Join(t.TempDir(), "launches.jsonl")
			write(t, path, "")
			if err := os.Mkdir(path+".1", 0o700); err != nil {
				t.Fatal(err)
			}
			return path
		},
	} {
		w := get(t, newServer(t, Source{LaunchLog: mk()}), "/api/launches", bearer)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%s = %d %s, want a JSON error", name, w.Code, w.Body)
		}
	}
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		locked := filepath.Join(t.TempDir(), "launches.jsonl")
		write(t, locked, `{"v":1,"event":"launch","time":"t"}`+"\n")
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		if w := get(t, newServer(t, Source{LaunchLog: locked}), "/api/launches", bearer); w.Code != http.StatusInternalServerError {
			t.Errorf("an unreadable log = %d %s, want 500", w.Code, w.Body)
		}
	}
}

// ---- the report file ----

func validReport(reason string) string {
	var b strings.Builder
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Counts: reconcile.Counts{Agents: 1, ClaimInvalid: 1}, Processes: []reconcile.Row{
		{Device: "d", PID: 1, Start: "t1", Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid, Reason: reason},
	}}
	if err := rep.WriteJSON(&b); err != nil {
		panic(err)
	}
	return b.String()
}

func TestReportFileProblemsAreShownAsErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	s := newServer(t, Source{Report: path})
	future := time.Now()
	next := func() { future = future.Add(time.Hour); _ = os.Chtimes(path, future, future) }

	for name, c := range map[string]struct{ content, want string }{
		"empty":          {"", "not a reconcile report"},
		"not json":       {"hello", "not a reconcile report"},
		"truncated":      {validReport("x")[:40], "not a reconcile report"},
		"an array":       {`[1,2]`, "not a reconcile report"},
		"no version":     {`{"counts":{}}`, "schema version 0"},
		"a newer schema": {`{"v":2,"processes":[]}`, "schema version 2"},
		"a string":       {`"v"`, "not a reconcile report"},
		"a wrong type":   {`{"v":1,"processes":"many"}`, "not a reconcile report"},
	} {
		write(t, path, c.content)
		next()
		w := get(t, s, "/api/report", bearer)
		if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), c.want) || !strings.Contains(w.Body.String(), `"error"`) {
			t.Errorf("%s: %d %s, want 422 with %q", name, w.Code, w.Body, c.want)
		}
	}

	// A report that went away, and came back: the page follows both.
	write(t, path, validReport("first"))
	next()
	var p ReportPayload
	decode(t, get(t, s, "/api/report", bearer), &p)
	if p.Agents[0].Reason != "first" || p.File != path {
		t.Fatalf("report = %+v", p)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if w := get(t, s, "/api/report", bearer); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("a deleted report = %d, want 422 (not the cached answer)", w.Code)
	}
	write(t, path, validReport("second"))
	next()
	decode(t, get(t, s, "/api/report", bearer), &p)
	if p.Agents[0].Reason != "second" {
		t.Errorf("the restored report was not read: %+v", p.Agents)
	}

	// Replaced by renaming another file over it (how 'reconcile --out' and
	// editors do it), with a text of the same length.
	other := filepath.Join(dir, "other.json")
	write(t, other, validReport("third!"))
	next()
	_ = os.Chtimes(other, future, future)
	if err := os.Rename(other, path); err != nil {
		t.Skipf("cannot replace the file here: %v", err)
	}
	decode(t, get(t, s, "/api/report", bearer), &p)
	if p.Agents[0].Reason != "third!" {
		t.Errorf("a replaced report was not read: %+v", p.Agents)
	}

	// A directory is not a report.
	if w := get(t, newServer(t, Source{Report: dir}), "/api/report", bearer); w.Code != http.StatusUnprocessableEntity {
		t.Errorf("a directory as the report = %d, want 422", w.Code)
	}
}

func TestReportPayloadCarriesInputsProblemsAndAgents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	write(t, path, `{"v":1,"inputs":[{"format":"events","file":"e.ndjson","events":3}],"counts":{"agents":1,"mine":1},"problems":["line 4: bad"],`+
		`"processes":[{"device":"d","pid":1,"start":"t1","role":"agent","verdict":"verified","mine":true,"name":"claude","sources":["events"]},`+
		`{"device":"d","pid":9,"start":"t9","role":"descendant","name":"node","agent_process":{"pid":1,"start":"t1"},"sources":["events"]},`+
		`{"device":"d","pid":5,"start":"t5","role":"launcher","name":"agent-tag","sources":["events"]}]}`)
	var raw map[string]json.RawMessage
	decode(t, get(t, newServer(t, Source{Report: path}), "/api/report", bearer), &raw)
	var p ReportPayload
	b, _ := json.Marshal(raw)
	_ = json.Unmarshal(b, &p)
	if len(p.Inputs) != 1 || p.Inputs[0].Events != 3 || len(p.Problems) != 1 || len(p.Agents) != 1 || len(p.Agents[0].Children) != 1 || p.Agents[0].Children[0].Name != "node" || len(p.Launchers) != 1 || p.Counts.Mine != 1 {
		t.Errorf("report = %+v", p)
	}
	if _, ok := raw["llm"]; ok {
		t.Error("llm member without an llm section")
	}
	// A report with no inputs says [] and not null.
	write(t, path, `{"v":1,"processes":[]}`)
	var q map[string]json.RawMessage
	decode(t, get(t, newServer(t, Source{Report: path}), "/api/report", bearer), &q)
	if string(q["inputs"]) != "[]" || string(q["agents"]) != "[]" || string(q["launchers"]) != "[]" {
		t.Errorf("empty report: inputs %s agents %s launchers %s", q["inputs"], q["agents"], q["launchers"])
	}
}

func TestReportServedWhileTheFileIsReplaced(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a file that is open cannot be replaced on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	write(t, path, validReport("v0"))
	s := newServer(t, Source{Report: path})

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 1; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			tmp := filepath.Join(dir, "tmp.json")
			_ = os.WriteFile(tmp, []byte(validReport(fmt.Sprintf("v%d", i))), 0o600)
			at := time.Now().Add(time.Duration(i) * time.Second)
			_ = os.Chtimes(tmp, at, at)
			_ = os.Rename(tmp, path)
		}
	}()
	var readers sync.WaitGroup
	for range 4 {
		readers.Add(1)
		go func() {
			defer readers.Done()
			for range 100 {
				w := get(t, s, "/api/report", bearer)
				var p ReportPayload
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &p) != nil || len(p.Agents) != 1 || !strings.HasPrefix(p.Agents[0].Reason, "v") {
					t.Errorf("a report that is replaced was served as %d %.200s", w.Code, w.Body)
					return
				}
			}
		}()
	}
	readers.Wait()
	close(stop)
	wg.Wait()
}

// ---- the gateway log ----

func gwLine(sec int, decision string, extra string) string {
	return fmt.Sprintf(`{"v":1,"time":%q,"decision":%q%s}`, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Add(time.Duration(sec)*time.Second).Format(time.RFC3339), decision, extra) + "\n"
}

func TestGatewayAggregation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	write(t, path,
		// Out of order on purpose: the page sorts by time, not by position.
		gwLine(30, "forwarded", `,"verdict":"verified","launch_id":"`+a+`","tag_id":"agt2_new","owner":"New","agent":"bot","host":"h2","request_bytes":10,"response_bytes":20`)+
			gwLine(10, "forwarded", `,"verdict":"verified","launch_id":"`+a+`","tag_id":"agt2_old","owner":"Old","agent":"bot","host":"h2","request_bytes":1,"response_bytes":2`)+
			gwLine(20, "rejected", `,"verdict":"claim-invalid","reason":"binding-mismatch:exe","launch_id":"`+b+`"`)+
			gwLine(25, "denied", `,"reason":"no-tag","launch_id":"`+b+`"`)+
			gwLine(26, "error", `,"launch_id":"`+b+`"`)+
			gwLine(27, "allowed", `,"verdict":"untagged"`)+
			gwLine(5, "forwarded", `,"launch_id":"`+b+`"`)+
			// Not records: other version, no time, no decision, not an object.
			`{"v":2,"time":"2026-12-01T10:00:00Z","decision":"forwarded"}`+"\n"+
			`{"v":1,"decision":"forwarded"}`+"\n"+
			`{"v":1,"time":"2026-12-01T10:00:00Z"}`+"\n"+
			`{"v":1,"time":"yesterday","decision":"forwarded"}`+"\n"+
			"[1]\n\x00\x01\x02\n")
	p, err := loadGateway(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Requests != 7 || p.Skipped != 6 {
		t.Errorf("requests %d skipped %d, want 7 and 6", p.Requests, p.Skipped)
	}
	wantDecisions := map[string]int{"forwarded": 3, "rejected": 1, "denied": 1, "error": 1, "allowed": 1}
	if !reflect.DeepEqual(p.Decisions, wantDecisions) {
		t.Errorf("decisions = %v, want %v", p.Decisions, wantDecisions)
	}
	if !reflect.DeepEqual(p.Verdicts, map[string]int{"verified": 2, "claim-invalid": 1, "untagged": 1, "none": 3}) {
		t.Errorf("verdicts = %v (a request without a verdict counts as none)", p.Verdicts)
	}
	if !reflect.DeepEqual(p.Reasons, map[string]int{"binding-mismatch:exe": 1, "no-tag": 1}) || p.RequestBytes != 11 || p.ResponseBytes != 22 {
		t.Errorf("reasons %v, bytes %d/%d", p.Reasons, p.RequestBytes, p.ResponseBytes)
	}
	if p.First != "2026-12-01T10:00:05Z" || p.Last != "2026-12-01T10:00:30Z" {
		t.Errorf("first %s last %s", p.First, p.Last)
	}
	var times []int
	for _, r := range p.Records {
		times = append(times, r.Time.Second())
	}
	if !reflect.DeepEqual(times, []int{30, 27, 26, 25, 20, 10, 5}) {
		t.Errorf("records by second = %v, want newest first", times)
	}
	// Launches: newest activity first; the requests that name none are one entry.
	var ids []string
	byID := map[string]GatewayLaunch{}
	for _, l := range p.Launches {
		ids = append(ids, l.LaunchID)
		byID[l.LaunchID] = l
	}
	if !reflect.DeepEqual(ids, []string{a, "", b}) {
		t.Errorf("launches = %q, want newest first with the empty id as one entry", ids)
	}
	if l := byID[a]; l.Requests != 2 || l.Forwarded != 2 || l.TagID != "agt2_new" || l.Owner != "New" || l.Host != "h2" || l.RequestBytes != 11 || l.First != "2026-12-01T10:00:10Z" || l.Last != "2026-12-01T10:00:30Z" {
		t.Errorf("launch a = %+v, want the newest request to name the tag, owner and host", l)
	}
	if l := byID[b]; l.Requests != 4 || l.Forwarded != 1 || l.Rejected != 2 || l.Errors != 1 || l.Verdicts["none"] != 3 || l.Verdicts["claim-invalid"] != 1 {
		t.Errorf("launch b = %+v", l)
	}
	if l := byID[""]; l.Requests != 1 || l.Forwarded != 1 {
		t.Errorf("requests without a launch = %+v", l)
	}
}

func TestGatewayEmptyAndCapped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gateway.jsonl")
	write(t, path, "")
	var raw map[string]json.RawMessage
	decode(t, get(t, newServer(t, Source{GatewayLog: path}), "/api/gateway", bearer), &raw)
	for k, want := range map[string]string{"launches": "[]", "records": "[]", "decisions": "{}", "verdicts": "{}", "reasons": "{}", "requests": "0"} {
		if string(raw[k]) != want {
			t.Errorf("empty log: %s = %s, want %s", k, raw[k], want)
		}
	}
	for _, k := range []string{"first", "last"} {
		if _, ok := raw[k]; ok {
			t.Errorf("empty log has %s", k)
		}
	}

	// More launches than the page shows: the newest are kept, the totals are not.
	var b strings.Builder
	n := gatewayLaunchMax + 50
	for i := range n {
		b.WriteString(gwLine(i, "forwarded", fmt.Sprintf(`,"launch_id":"%032d"`, i)))
	}
	write(t, path, b.String())
	p, err := loadGateway(path)
	if err != nil {
		t.Fatal(err)
	}
	if p.Requests != n || len(p.Launches) != gatewayLaunchMax || p.Launches[0].LaunchID != fmt.Sprintf("%032d", n-1) || p.Launches[gatewayLaunchMax-1].LaunchID != fmt.Sprintf("%032d", n-gatewayLaunchMax) {
		t.Errorf("%d requests, %d launches, first %s: want the newest %d launches", p.Requests, len(p.Launches), p.Launches[0].LaunchID, gatewayLaunchMax)
	}
}

func TestHugeLinesAreReadOrRefusedCleanly(t *testing.T) {
	dir := t.TempDir()
	// A line far longer than a scanner's default buffer is still a record.
	big := strings.Repeat("x", 1<<20)
	gw := filepath.Join(dir, "gateway.jsonl")
	write(t, gw, gwLine(1, "forwarded", `,"detail":"`+big+`"`)+gwLine(2, "forwarded", ""))
	s := newServer(t, Source{GatewayLog: gw})
	var p GatewayPayload
	w := get(t, s, "/api/gateway", bearer)
	decode(t, w, &p)
	if p.Requests != 2 || len(p.Records) != 2 || len(p.Records[1].Detail) != 1<<20 {
		t.Errorf("a 1 MiB record: %d requests", p.Requests)
	}
	launches := filepath.Join(dir, "launches.jsonl")
	write(t, launches, `{"v":1,"event":"launch","time":"t","command":"`+big+`"}`+"\n")
	var lp LaunchesPayload
	decode(t, get(t, newServer(t, Source{LaunchLog: launches}), "/api/launches", bearer), &lp)
	if lp.Total != 1 || len(lp.Records[0].Command) != 1<<20 {
		t.Errorf("a 1 MiB launch record: %+v", lp.Total)
	}

	// A line past the limit of what is read is an error that names the line,
	// as a JSON error on the page, not a crash or a hang.
	over := filepath.Join(dir, "over.jsonl")
	f, err := os.Create(over)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(gwLine(1, "forwarded", ""))
	_, _ = f.WriteString(strings.Repeat("x", maxLine+1024))
	_, _ = f.WriteString("\n")
	f.Close()
	for _, c := range []struct{ path, src string }{{"/api/gateway", "gw"}, {"/api/launches", "launches"}} {
		src := Source{GatewayLog: over}
		if c.src == "launches" {
			src = Source{LaunchLog: over}
		}
		w := get(t, newServer(t, src), c.path, bearer)
		if w.Code < 400 || !strings.Contains(w.Body.String(), "line 2") || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			t.Errorf("GET %s with a line past the limit = %d %.200s, want a JSON error naming line 2", c.path, w.Code, w.Body)
		}
	}
}

func TestGatewayLogReloadsWhenItGrows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	write(t, path, gwLine(1, "forwarded", ""))
	s := newServer(t, Source{GatewayLog: path})
	var p GatewayPayload
	decode(t, get(t, s, "/api/gateway", bearer), &p)
	if p.Requests != 1 {
		t.Fatalf("requests = %d", p.Requests)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(gwLine(2, "rejected", ""))
	f.Close()
	decode(t, get(t, s, "/api/gateway", bearer), &p)
	if p.Requests != 2 || p.Decisions["rejected"] != 1 {
		t.Errorf("after the gateway logged another request: %+v", p)
	}
	// A line that is still being written (no newline yet) is skipped, not fatal.
	f, _ = os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	_, _ = f.WriteString(`{"v":1,"time":"2026-12-01T10:00:09Z","deci`)
	f.Close()
	decode(t, get(t, s, "/api/gateway", bearer), &p)
	if p.Requests != 2 || p.Skipped != 1 {
		t.Errorf("a half written last line: requests %d skipped %d, want 2 and 1", p.Requests, p.Skipped)
	}
}

// maxLine is the longest line the readers take (telemetry.EachLine).
const maxLine = 16 << 20

// ---- hostile text ----

// hostile are texts a process name, an account, a reason or a command line
// can hold: whatever they contain must reach the page as text.
var hostile = []string{
	`<img src=x onerror=alert(1)>`,
	`"><script>alert(1)</script>`,
	`</script><script>alert(1)</script>`,
	`'; alert(1); //`,
	`javascript:alert(document.cookie)`,
	`<svg/onload=alert(1)>`,
	"line" + "\u2028" + "separator" + "\u2029" + "and\nnewline",
	`{{constructor.constructor('alert(1)')()}}`,
	`&lt;b&gt;&amp;<!--`,
	"\x00\x1b[31mred\x07",
	"\\u003cscript\\u003e", // an escape sequence that is only text
	strings.Repeat("<a>", 10000),
	strings.Repeat("A", 256<<10),
}

// assertText checks that body is JSON that carries every hostile text back
// unchanged, with no character in it that a browser or a script tag could take
// for markup.
func assertText(t *testing.T, what string, body []byte, texts []string) {
	t.Helper()
	if !json.Valid(body) {
		t.Errorf("%s: not valid JSON: %.200s", what, body)
		return
	}
	for _, bad := range []string{"<", ">", "\u2028", "\u2029"} {
		if strings.Contains(string(body), bad) {
			t.Errorf("%s: the body holds a raw %q; JSON must escape it", what, bad)
		}
	}
	var v any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Errorf("%s: %v", what, err)
		return
	}
	found := map[string]bool{}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			found[x] = true
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for k, e := range x {
				found[k] = true
				walk(e)
			}
		}
	}
	walk(v)
	for _, h := range texts {
		if !found[h] {
			t.Errorf("%s: the text %.40q did not come back unchanged", what, h)
		}
	}
}

func TestHostileTextComesBackAsEscapedJSON(t *testing.T) {
	dir := t.TempDir()
	text := func(i int) string { return hostile[i%len(hostile)] }
	n := 0
	next := func() string { n++; return text(n) }
	used := map[string]bool{}
	use := func(s string) string { used[s] = true; return s }

	rep := &reconcile.Report{V: reconcile.SchemaVersion}
	for range hostile {
		rep.Processes = append(rep.Processes, reconcile.Row{
			Device: use(next()), PID: n, Start: "t", Role: reconcile.RoleAgent, Verdict: reconcile.ClaimInvalid,
			Name: use(next()), Owner: use(next()), Reason: use(next()), Detail: use(next()), Image: use(next()), Agent: use(next()), Purpose: use(next()),
			Account: &telemetry.Account{Name: use(next())}, Notes: []string{use(next())}, Links: map[string]string{use(next()): use(next())},
		})
		rep.Processes = append(rep.Processes, reconcile.Row{
			Device: rep.Processes[len(rep.Processes)-1].Device, PID: 1000 + n, Start: "t", Role: reconcile.RoleDescendant, Name: use(next()),
			AgentProcess: &reconcile.ProcRef{PID: rep.Processes[len(rep.Processes)-1].PID, Start: "t"},
		})
	}
	rep.Problems = []string{use(next())}
	scanned := func(context.Context) (*ScanResult, error) {
		return &ScanResult{Time: time.Now(), Device: use(next()), Report: rep, Notes: []string{use(next())}}, nil
	}
	reportPath := filepath.Join(dir, "report.json")
	var rb strings.Builder
	if err := rep.WriteJSON(&rb); err != nil {
		t.Fatal(err)
	}
	write(t, reportPath, rb.String())

	var launch, gw strings.Builder
	for i := range hostile {
		rec, _ := json.Marshal(map[string]any{"v": 1, "event": "launch", "time": "t", "command": use(next()), "owner": use(next()), "reason": use(next()), "exe_path": use(next()), "agent": use(next()), "launch_id": strconv.Itoa(i)})
		launch.Write(rec)
		launch.WriteString("\n")
		g, _ := json.Marshal(map[string]any{"v": 1, "time": time.Date(2026, 12, 1, 10, 0, i, 0, time.UTC), "decision": "rejected", "path": use(next()), "owner": use(next()), "reason": use(next()), "detail": use(next()), "agent": use(next()), "launch_id": use(next()), "host": use(next())})
		gw.Write(g)
		gw.WriteString("\n")
	}
	write(t, filepath.Join(dir, "launches.jsonl"), launch.String())
	write(t, filepath.Join(dir, "gateway.jsonl"), gw.String())

	s := New(Source{
		Version: "v", Device: use(next()), Home: use(next()), Scan: scanned,
		Tags: func() ([]Tag, error) {
			return []Tag{{ID: use(next()), Owner: use(next()), Agent: use(next()), Purpose: use(next()), Users: []string{use(next())}, Exe: []string{use(next())}, Launch: []string{use(next())}, Hosts: []string{use(next())}, Links: map[string]string{use(next()): use(next())}, Status: use(next())}}, nil
		},
		Revoked: func() ([]Revoked, error) {
			return []Revoked{{ID: use(next()), KID: use(next()), Reason: use(next())}}, nil
		},
		LaunchLog:  filepath.Join(dir, "launches.jsonl"),
		Report:     reportPath,
		GatewayLog: filepath.Join(dir, "gateway.jsonl"),
		Approvals: func(time.Time) (*ApprovalsPayload, error) {
			return &ApprovalsPayload{Dir: use(next()), Notes: []string{use(next())}, Requests: []Approval{{
				Request: "apr_00a2f171090bdc4d", Surface: "hook", State: "pending", Tool: use(next()), Detail: use(next()), Rule: use(next()), Message: use(next()),
				TagID: use(next()), Kind: use(next()), Host: use(next()), Launch: use(next()), Session: use(next()), Command: "agent-tag approve apr_00a2f171090bdc4d",
				Created: "2026-12-06T10:00:00Z", Last: "2026-12-06T10:00:00Z", Count: 1,
			}}}, nil
		},
	}, testToken, nil)

	// Every endpoint is checked for the texts it is given; collect them per
	// endpoint from the body and compare with the ones that were made up.
	for _, p := range []string{"/api/meta", "/api/scan", "/api/tags", "/api/revoked", "/api/launches", "/api/report", "/api/gateway", "/api/approvals"} {
		w := serve(t, s, "GET", p, bearer)
		if w.Code != 200 {
			t.Errorf("GET %s = %d %.200s", p, w.Code, w.Body)
			continue
		}
		if ct := w.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
			t.Errorf("GET %s Content-Type = %q", p, ct)
		}
		var only []string
		for h := range used {
			if strings.Contains(w.Body.String(), jsonEscaped(h)) {
				only = append(only, h)
			}
		}
		if len(only) == 0 {
			t.Errorf("GET %s carried none of the hostile texts: the test lost them", p)
		}
		assertText(t, p, w.Body.Bytes(), only)
	}
}

// jsonEscaped is how encoding/json writes s inside a string, without the quotes.
func jsonEscaped(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

func TestRefusalsDoNotEchoTheRequest(t *testing.T) {
	s := New(Source{}, testToken, LoopbackHosts("4000"))
	evil := `<script>alert(1)</script>`
	for _, c := range []struct {
		name, method, target string
		mod                  func(*http.Request)
	}{
		{"path without a token", "GET", "/" + evil, func(r *http.Request) { r.Host = "127.0.0.1:4000" }},
		{"path with a token", "GET", "/" + evil, func(r *http.Request) { r.Host = "127.0.0.1:4000"; setBearer(testToken)(r) }},
		{"api path with a token", "GET", "/api/" + evil, func(r *http.Request) { r.Host = "127.0.0.1:4000"; setBearer(testToken)(r) }},
		{"query", "GET", "/?q=" + evil + "&token=" + evil, func(r *http.Request) { r.Host = "127.0.0.1:4000" }},
		{"limit", "GET", "/api/launches?limit=" + evil, func(r *http.Request) { r.Host = "127.0.0.1:4000"; setBearer(testToken)(r) }},
		{"host", "GET", "/", func(r *http.Request) { r.Host = evil }},
		{"method", "FOO", "/", func(r *http.Request) { r.Host = "127.0.0.1:4000" }},
		{"fetch site", "GET", "/", func(r *http.Request) { r.Host = "127.0.0.1:4000"; r.Header.Set("Sec-Fetch-Site", evil) }},
		{"authorization", "GET", "/", func(r *http.Request) { r.Host = "127.0.0.1:4000"; r.Header.Set("Authorization", "Bearer "+evil) }},
	} {
		w := serve(t, s, c.method, c.target, c.mod)
		if strings.Contains(w.Body.String(), "<script") || strings.Contains(w.Body.String(), "alert(1)") {
			t.Errorf("%s: the answer repeats the request: %s", c.name, w.Body)
		}
		if ct := w.Header().Get("Content-Type"); strings.Contains(ct, "html") {
			t.Errorf("%s: a refusal served as %q", c.name, ct)
		}
	}
}
