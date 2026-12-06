package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/fleet/synth"
)

var fleetNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func fleetDay(back, hour int) time.Time {
	return fleetNow.AddDate(0, 0, -back).Truncate(24 * time.Hour).Add(time.Duration(hour) * time.Hour)
}

func spec(name string, class fleet.Class, pid int) synth.Spec {
	s := synth.Spec{Name: name, Class: class, PID: pid, Start: time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC).Add(time.Duration(pid) * time.Second)}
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

func fleetServer(t *testing.T, dir string) *Server {
	t.Helper()
	s := New(Source{Version: "test", Device: "dev", Fleet: dir}, testToken, nil)
	s.now = func() time.Time { return fleetNow }
	return s
}

// fleetGet requests path, decodes a 200 answer into v (when given) and returns the status.
func fleetGet(t *testing.T, s *Server, path string, v any) int {
	t.Helper()
	w := get(t, s, path, bearer)
	if v != nil && w.Code == http.StatusOK {
		decode(t, w, v)
	}
	return w.Code
}

// seededFleet writes a fleet whose every count and change is known.
func seededFleet(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	old, now := fleetDay(7, 9), fleetDay(0, 9)
	snap := func(host, id string, at time.Time, as ...synth.Spec) {
		if _, err := synth.WriteSnapshot(dir, synth.Snap{Host: host, DeviceID: id, At: at, Agents: as}); err != nil {
			t.Fatal(err)
		}
	}
	snap("stable", "ht1:1", old, spec("claude-code", fleet.Mine, 10))
	snap("stable", "ht1:1", now, spec("claude-code", fleet.Mine, 10))
	snap("sloppy", "ht1:2", old, spec("cursor", fleet.Untagged, 20))
	snap("sloppy", "ht1:2", now, spec("cursor", fleet.Mine, 20), spec("aider", fleet.Untagged, 30))
	snap("shared", "ht1:3", old, spec("claude-code", fleet.Mine, 10))
	snap("shared", "ht1:3", now, spec("claude-code", fleet.Mine, 10), spec("codex-cli", fleet.Other, 40))
	snap("broken", "ht1:4", old, spec("claude-code", fleet.Mine, 50))
	snap("broken", "ht1:4", now, spec("claude-code", fleet.Invalid, 50))
	snap("gone", "ht1:5", old, spec("claude-code", fleet.Mine, 10))
	snap("old-name", "ht1:6", old, spec("claude-code", fleet.Mine, 10))
	snap("new-name", "ht1:6", now, spec("claude-code", fleet.Mine, 10))
	snap("fresh", "ht1:7", now, spec("goose", fleet.Untagged, 60))
	return dir
}

func TestFleetPagesNeedAFleetDirectory(t *testing.T) {
	h := newServer(t, Source{})
	for _, p := range []string{"/api/fleet", "/api/fleet/hosts", "/api/fleet/changes", "/api/fleet/host?key=x"} {
		if w := get(t, h, p, bearer); w.Code != http.StatusNotFound {
			t.Errorf("GET %s without --fleet = %d, want 404", p, w.Code)
		}
	}
}

func TestFleetCountsMatchTheMergedReports(t *testing.T) {
	s := fleetServer(t, seededFleet(t))
	var over fleet.Overview
	if code := fleetGet(t, s, "/api/fleet?days=14", &over); code != 200 {
		t.Fatalf("status %d", code)
	}
	// The newest report of each reporting host: stable 1 mine, sloppy mine+untagged, shared mine+other, broken invalid,
	// old-name/new-name one host with 1 mine, fresh 1 untagged. "gone" reported 7 days ago: silent.
	if over.Hosts.Total != 7 || over.Hosts.Silent != 1 {
		t.Errorf("hosts %+v, want 7 in all with 1 silent (a host renamed in between is one host)", over.Hosts)
	}
	want := fleet.Tally{Total: 8, Mine: 4, Untagged: 2, Other: 1, Invalid: 1}
	if over.Totals != want {
		t.Errorf("totals = %+v, want %+v", over.Totals, want)
	}
	if over.Hosts.Attention != 4 {
		t.Errorf("hosts needing a look = %d, want 4 (sloppy, shared, broken, fresh)", over.Hosts.Attention)
	}
	if over.Reports != 12 || over.Skipped != 0 || len(over.Problems) != 0 {
		t.Errorf("reports %d skipped %d problems %q", over.Reports, over.Skipped, over.Problems)
	}
	if len(over.Worst) == 0 || over.Worst[0].Name != "broken" {
		t.Errorf("worst hosts = %+v, want broken first (an invalid claim)", over.Worst)
	}
	if len(over.Trend) != 8 {
		t.Errorf("trend has %d days, want the 8 from the first report", len(over.Trend))
	}
	if last := over.Trend[len(over.Trend)-1]; last.Total != want.Total {
		t.Errorf("the last trend day adds up to %d agents, want %d", last.Total, want.Total)
	}

	var hosts struct {
		Hosts []fleet.HostRow `json:"hosts"`
	}
	fleetGet(t, s, "/api/fleet/hosts", &hosts)
	if len(hosts.Hosts) != 7 {
		t.Fatalf("host rows = %d, want 7", len(hosts.Hosts))
	}
	for _, r := range hosts.Hosts {
		if r.DeviceID == "ht1:6" && (r.Name != "new-name" || len(r.Aliases) != 1 || r.Aliases[0] != "old-name" || r.Snapshots != 2) {
			t.Errorf("the renamed host = %+v", r)
		}
	}

	var d fleet.HostDetail
	fleetGet(t, s, "/api/fleet/host?key="+"id%3Aht1%3A2", &d)
	if d.Name != "sloppy" || len(d.Agents) != 2 || len(d.History) != 2 {
		t.Errorf("host detail = %+v", d)
	}
	if code := fleetGet(t, s, "/api/fleet/host?key=id%3Anobody", nil); code != http.StatusNotFound {
		t.Errorf("an unknown host = %d, want 404", code)
	}
	if code := fleetGet(t, s, "/api/fleet/host", nil); code != http.StatusBadRequest {
		t.Errorf("no key = %d, want 400", code)
	}
}

func TestFleetWhatChangedListsExactlyTheSeededChanges(t *testing.T) {
	s := fleetServer(t, seededFleet(t))
	var d fleet.Diff
	fleetGet(t, s, "/api/fleet/changes?from="+fleetDay(7, 0).Format("2006-01-02")+"&to=latest", &d)
	names := func(cs []fleet.Change) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Host+"/"+c.Agent)
		}
		return strings.Join(out, ",")
	}
	hosts := func(hs []fleet.HostChange) string {
		var out []string
		for _, h := range hs {
			out = append(out, h.Name)
		}
		return strings.Join(out, ",")
	}
	for what, got := range map[string][2]string{
		"new untagged":      {names(d.NewUntagged), "fresh/goose,sloppy/aider"},
		"resolved untagged": {names(d.ResolvedUntagged), "sloppy/cursor"},
		"new foreign":       {names(d.NewForeign), "shared/codex-cli"},
		"now failing":       {names(d.NowFailing), "broken/claude-code"},
		"stopped failing":   {names(d.StoppedFailing), ""},
		"went silent":       {hosts(d.WentSilent), "gone"},
		"added hosts":       {hosts(d.AddedHosts), "fresh"},
		"returned":          {hosts(d.Returned), ""},
	} {
		if got[0] != got[1] {
			t.Errorf("%s = %q, want %q", what, got[0], got[1])
		}
	}
	if len(d.More) != 0 {
		t.Errorf("nothing was cut, but more = %v", d.More)
	}
}

func TestFleetChangeQueriesAreChecked(t *testing.T) {
	s := fleetServer(t, seededFleet(t))
	for path, want := range map[string]int{
		"/api/fleet?days=0":                  400,
		"/api/fleet?days=366":                400,
		"/api/fleet?days=x":                  400,
		"/api/fleet?days=365":                200,
		"/api/fleet/changes?from=yesterday":  400,
		"/api/fleet/changes?to=2026-13-40":   400,
		"/api/fleet/changes?from=latest":     400, // not earlier than to
		"/api/fleet/changes?from=2026-12-01": 200,
		"/api/fleet/changes?from=2026-12-01T00:00:00Z&to=2026-12-05T00:00:00Z": 200,
		"/api/fleet/changes?from=2026-12-05&to=2026-12-01":                     400,
	} {
		if code := fleetGet(t, s, path, nil); code != want {
			t.Errorf("GET %s = %d, want %d", path, code, want)
		}
	}
}

func TestFleetDirectoryIsNeverChosenByARequest(t *testing.T) {
	dir := seededFleet(t)
	outside := t.TempDir()
	if _, err := synth.WriteSnapshot(outside, synth.Snap{Host: "outsider", DeviceID: "ht1:out", At: fleetDay(0, 9)}); err != nil {
		t.Fatal(err)
	}
	s := fleetServer(t, dir)
	for _, p := range []string{"/api/fleet?dir=" + outside, "/api/fleet/hosts?dir=" + outside, "/api/fleet/host?key=" + outside, "/api/fleet/changes?dir=" + filepath.ToSlash(outside)} {
		w := get(t, s, p, bearer)
		if strings.Contains(w.Body.String(), "outsider") {
			t.Errorf("GET %s read a directory the request named", p)
		}
	}
}

func TestFleetAnswersChangeWithTheDirectory(t *testing.T) {
	dir := seededFleet(t)
	s := fleetServer(t, dir)
	later := fleetNow
	s.now = func() time.Time { return later }
	var a fleet.Overview
	fleetGet(t, s, "/api/fleet", &a)
	if _, err := synth.WriteSnapshot(dir, synth.Snap{Host: "late-comer", DeviceID: "ht1:9", At: fleetDay(0, 10), Agents: []synth.Spec{spec("goose", fleet.Untagged, 5)}}); err != nil {
		t.Fatal(err)
	}
	// Within the listing's life the answer stands; later the new file shows.
	later = fleetNow.Add(40 * time.Second)
	var b fleet.Overview
	fleetGet(t, s, "/api/fleet", &b)
	if a.Hosts.Total != 7 || b.Hosts.Total != 8 || b.Totals.Untagged != a.Totals.Untagged+1 {
		t.Errorf("hosts %d then %d, untagged %d then %d", a.Hosts.Total, b.Hosts.Total, a.Totals.Untagged, b.Totals.Untagged)
	}
}

func TestFleetRoutesAnswer304UntilTheDirectoryChanges(t *testing.T) {
	s := fleetServer(t, seededFleet(t))
	w := get(t, s, "/api/fleet/hosts", bearer)
	etag := w.Header().Get("ETag")
	if etag == "" || w.Code != 200 {
		t.Fatalf("status %d etag %q", w.Code, etag)
	}
	w = get(t, s, "/api/fleet/hosts", both(bearer, ifNoneMatch(etag)))
	if w.Code != http.StatusNotModified || w.Body.Len() != 0 {
		t.Errorf("a repeated request = %d with %d bytes, want 304 and no body", w.Code, w.Body.Len())
	}
}

// 500 hosts reporting for 30 days, a file each: the pages must stay quick. The first request reads
// every file; after that the answers come from memory and are small.
func TestFleetStaysResponsiveAt500HostsAnd30Days(t *testing.T) {
	if testing.Short() {
		t.Skip("writes about 14,500 files")
	}
	dir := t.TempDir()
	if err := synth.Generate(dir, synth.Config{Hosts: 500, Days: 30, End: fleetNow, Seed: 11, Gateway: true}); err != nil {
		t.Fatal(err)
	}
	s := fleetServer(t, dir)

	start := time.Now()
	var over fleet.Overview
	if code := fleetGet(t, s, "/api/fleet?days=30", &over); code != 200 {
		t.Fatalf("status %d", code)
	}
	cold := time.Since(start)
	if over.Hosts.Total != 500 {
		t.Errorf("hosts = %d, want 500 (renamed hosts are one host)", over.Hosts.Total)
	}
	if over.Reports < 12000 || len(over.Trend) != 30 {
		t.Errorf("reports %d, trend days %d", over.Reports, len(over.Trend))
	}
	t.Logf("first answer, reading %d files: %v", over.Files, cold)
	if cold > 60*time.Second {
		t.Errorf("the first answer took %v", cold)
	}

	for _, p := range []string{"/api/fleet?days=30", "/api/fleet/hosts", "/api/fleet/changes?from=2026-11-29&to=latest", "/api/fleet/changes?from=2026-12-04&to=2026-12-05"} {
		// The first request of each builds it; the second must be fast.
		get(t, s, p, bearer)
		// The fastest of three: one slow answer is a busy machine (the answer is the same bytes from
		// memory every time), a page that is slow every time is the regression this guards against.
		var w *httptest.ResponseRecorder
		took := time.Hour
		for range 3 {
			begin := time.Now()
			r := get(t, s, p, both(bearer, gzipped))
			if d := time.Since(begin); d < took {
				w, took = r, d
			}
		}
		if w.Code != 200 {
			t.Errorf("GET %s = %d", p, w.Code)
		}
		t.Logf("GET %s: %v, %d bytes gzipped (%d plain)", p, took, w.Body.Len(), len(gunzip(t, w.Body.Bytes())))
		if took > 500*time.Millisecond {
			t.Errorf("GET %s took %v when cached", p, took)
		}
		if w.Body.Len() > 200<<10 {
			t.Errorf("GET %s is %d bytes compressed: too much for a page that refreshes", p, w.Body.Len())
		}
	}

	// A new report shows after one more listing, without reading the rest again.
	if _, err := synth.WriteSnapshot(dir, synth.Snap{Host: "new-arrival", DeviceID: "ht1:new", At: fleetNow.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return fleetNow.Add(time.Minute) }
	begin := time.Now()
	var again fleet.Overview
	fleetGet(t, s, "/api/fleet?days=30", &again)
	t.Logf("an answer after one new report: %v", time.Since(begin))
	if again.Hosts.Total != 501 {
		t.Errorf("hosts after a new report = %d, want 501", again.Hosts.Total)
	}
	if time.Since(begin) > 5*time.Second {
		t.Errorf("one new report cost %v", time.Since(begin))
	}
}

func TestFleetHostsPayloadIsJSONWithoutPaths(t *testing.T) {
	s := fleetServer(t, seededFleet(t))
	w := get(t, s, "/api/fleet/hosts", bearer)
	var v map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	for _, r := range v["hosts"].([]any) {
		if f, _ := r.(map[string]any)["file"].(string); filepath.IsAbs(f) {
			t.Errorf("a row names the absolute path %q: the page may show where a report is below the directory, not where the directory is", f)
		}
	}
}
