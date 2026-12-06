package fleet_test

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/fleet/synth"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func day(n int, hour int) time.Time {
	return t0.AddDate(0, 0, -n).Truncate(24 * time.Hour).Add(time.Duration(hour) * time.Hour)
}

func at(h string, id string, when time.Time, agents ...synth.Spec) synth.Snap {
	return synth.Snap{Host: h, DeviceID: id, At: when, Agents: agents}
}

func agent(name string, class fleet.Class, pid int) synth.Spec {
	s := synth.Spec{Name: name, Class: class, PID: pid, Start: time.Date(2026, 11, 1, 8, 0, 0, 0, time.UTC).Add(time.Duration(pid) * time.Second)}
	switch class {
	case fleet.Mine, fleet.Verified:
		s.Owner, s.TagID = "acme", "agt2_acme"+name
	case fleet.Other:
		s.Owner, s.TagID = "partner-co", "agt2_partner"+name
	case fleet.Invalid:
		s.Owner, s.TagID, s.Reason = "acme", "agt2_acme"+name, "binding-mismatch:exe"
	}
	return s
}

func write(t *testing.T, dir string, snaps ...synth.Snap) {
	t.Helper()
	for _, s := range snaps {
		if _, err := synth.WriteSnapshot(dir, s); err != nil {
			t.Fatal(err)
		}
	}
}

func refresh(t *testing.T, dir string) (*fleet.Index, *fleet.Model) {
	t.Helper()
	ix := fleet.NewIndex(dir)
	m, err := ix.Refresh(t0)
	if err != nil {
		t.Fatal(err)
	}
	return ix, m
}

func TestARenamedHostWithADeviceIDIsOneHost(t *testing.T) {
	dir := t.TempDir()
	write(t, dir,
		at("build-1", "ht1:aaa", day(3, 9), agent("claude-code", fleet.Mine, 100)),
		at("build-1", "ht1:aaa", day(2, 9), agent("claude-code", fleet.Mine, 100)),
		at("ci-runner-7", "ht1:aaa", day(1, 9), agent("claude-code", fleet.Mine, 100)),
		at("other", "ht1:bbb", day(1, 9)),
	)
	_, m := refresh(t, dir)
	if len(m.Hosts) != 2 {
		t.Fatalf("hosts = %d, want 2 (the renamed host once)", len(m.Hosts))
	}
	h := m.Host("id:ht1:aaa")
	if h == nil || len(h.Obs) != 3 || h.Name != "ci-runner-7" || !reflect.DeepEqual(h.Aliases, []string{"build-1"}) {
		t.Fatalf("host = %+v", h)
	}
	if h.Obs[0].Tally.Total != 1 || h.Obs[2].Tally.Mine != 1 {
		t.Errorf("tallies: %+v %+v", h.Obs[0].Tally, h.Obs[2].Tally)
	}
}

func TestWithoutADeviceIDTheNameIsTheHost(t *testing.T) {
	dir := t.TempDir()
	s := func(h string, when time.Time) synth.Snap {
		return synth.Snap{Host: h, At: when, NoMeta: true, Agents: []synth.Spec{agent("cursor", fleet.Untagged, 5)}}
	}
	write(t, dir, s("Build-1", day(2, 9)), s("build-1", day(1, 9)), s("build-2", day(1, 9)))
	_, m := refresh(t, dir)
	if len(m.Hosts) != 2 {
		t.Fatalf("hosts = %d, want 2 (names differ only in case)", len(m.Hosts))
	}
}

func TestAnIDlessReportJoinsThePreviouslyKnownName(t *testing.T) {
	dir := t.TempDir()
	write(t, dir,
		at("build-1", "ht1:aaa", day(2, 9)),
		synth.Snap{Host: "build-1", At: day(1, 9), NoMeta: true, Agents: []synth.Spec{agent("cursor", fleet.Untagged, 5)}},
	)
	_, m := refresh(t, dir)
	if len(m.Hosts) != 1 || len(m.Hosts[0].Obs) != 2 {
		t.Fatalf("a report without an id and the name of a host with one is that host: %d hosts", len(m.Hosts))
	}
}

func TestAShortNameJoinsItsOnlyFullyQualifiedName(t *testing.T) {
	dir := t.TempDir()
	s := func(h string, when time.Time) synth.Snap {
		return synth.Snap{Host: h, At: when, NoMeta: true, Agents: []synth.Spec{agent("cursor", fleet.Untagged, 5)}}
	}
	write(t, dir, s("build-1", day(2, 9)), s("build-1.corp.example", day(1, 9)), s("db", day(1, 9)), s("db.a.example", day(1, 9)), s("db.b.example", day(1, 9)))
	_, m := refresh(t, dir)
	if len(m.Hosts) != 4 {
		names := []string{}
		for _, h := range m.Hosts {
			names = append(names, h.Name)
		}
		t.Fatalf("hosts = %v, want build-1 joined and db kept apart (two names share it)", names)
	}
}

func TestTheTimeComesFromTheSnapshotThenTheNameThenTheFile(t *testing.T) {
	dir := t.TempDir()
	meta := day(5, 10)
	write(t, dir, synth.Snap{Host: "a", At: meta})
	// No snapshot member: the time in the file name.
	p, err := synth.WriteSnapshot(dir, synth.Snap{Host: "b", At: day(4, 11), NoMeta: true, Agents: []synth.Spec{agent("cursor", fleet.Untagged, 5)}})
	if err != nil {
		t.Fatal(err)
	}
	// No snapshot member and no time in the name: the modification time.
	plain := filepath.Join(dir, "plain.json")
	data, _ := os.ReadFile(p)
	if err := os.WriteFile(plain, data, 0o644); err != nil {
		t.Fatal(err)
	}
	mod := day(3, 7)
	if err := os.Chtimes(plain, mod, mod); err != nil {
		t.Fatal(err)
	}
	_, m := refresh(t, dir)
	got := map[string]time.Time{}
	for _, h := range m.Hosts {
		for _, o := range h.Obs {
			got[o.File] = o.Time
		}
	}
	if !got["a/"+synth.FileName("a", meta)].Equal(meta) || !got["b/"+synth.FileName("b", day(4, 11))].Equal(day(4, 11)) || !got["plain.json"].Equal(mod) {
		t.Errorf("times = %v", got)
	}
}

func TestOnlyChangedFilesAreReadAgain(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, at("a", "ht1:a", day(1, 9)))
	ix, m1 := refresh(t, dir)
	m2, err := ix.Refresh(t0)
	if err != nil || m2 != m1 {
		t.Fatalf("an unchanged directory gave a new model (err %v)", err)
	}
	write(t, dir, at("a", "ht1:a", day(0, 9), agent("cursor", fleet.Untagged, 5)))
	m3, err := ix.Refresh(t0)
	if err != nil || m3 == m1 || len(m3.Hosts[0].Obs) != 2 || m3.Gen <= m1.Gen {
		t.Fatalf("a new file did not give a new model: %+v", m3)
	}
}

func TestBadFilesAreNamedAndSkipped(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, at("a", "ht1:a", day(1, 9)))
	for name, body := range map[string]string{"notes.json": `{"hello":"world"}`, "torn.json": `{"v":1,"processes":[`, "README.txt": `not a report`, ".hidden.json": `{}`} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	future := synth.Snap{Host: "later", DeviceID: "ht1:z", At: t0.AddDate(1, 0, 0)}
	write(t, dir, future)
	_, m := refresh(t, dir)
	if len(m.Hosts) != 1 || m.Skipped != 3 || m.Ignored < 2 {
		t.Errorf("hosts %d, skipped %d, ignored %d; problems %q", len(m.Hosts), m.Skipped, m.Ignored, m.Problems)
	}
	if len(m.Problems) != 3 {
		t.Errorf("problems = %q, want the three skipped files", m.Problems)
	}
}

func TestSymlinksAreNotFollowed(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	write(t, outside, at("x", "ht1:x", day(1, 9)))
	if err := os.Symlink(outside, filepath.Join(dir, "link")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if err := os.Symlink(filepath.Join(outside, "x", synth.FileName("x", day(1, 9))), filepath.Join(dir, "file.json")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	_, m := refresh(t, dir)
	if len(m.Hosts) != 0 {
		t.Errorf("a link led out of the directory: %d hosts", len(m.Hosts))
	}
}

// The diff of two moments lists exactly what changed in a fleet whose changes
// are all known.
func TestWhatChangedBetweenTwoMoments(t *testing.T) {
	dir := t.TempDir()
	old, now := day(7, 9), day(0, 9)
	tag := func(n string) synth.Spec { return agent(n, fleet.Mine, 10) }
	write(t, dir,
		// stable: nothing changes
		at("stable", "ht1:1", old, tag("claude-code")), at("stable", "ht1:1", now, tag("claude-code")),
		// a new untagged agent, and one that was untagged and is tagged now
		at("sloppy", "ht1:2", old, agent("cursor", fleet.Untagged, 20), tag("claude-code")),
		at("sloppy", "ht1:2", now, agent("cursor", fleet.Mine, 20), tag("claude-code"), agent("aider", fleet.Untagged, 30)),
		// a foreign tag appears, of a new owner
		at("shared", "ht1:3", old, tag("claude-code")),
		at("shared", "ht1:3", now, tag("claude-code"), agent("codex-cli", fleet.Other, 40)),
		// a tag that starts failing
		at("broken", "ht1:4", old, agent("claude-code", fleet.Mine, 50)),
		at("broken", "ht1:4", now, agent("claude-code", fleet.Invalid, 50)),
		// a host that goes silent
		at("gone", "ht1:5", old, tag("claude-code")),
		// a host that is renamed and so is not new or silent
		at("old-name", "ht1:6", old, tag("claude-code")), at("new-name", "ht1:6", now, tag("claude-code")),
		// a host that appears
		at("fresh", "ht1:7", now, agent("goose", fleet.Untagged, 60)),
	)
	_, m := refresh(t, dir)
	if len(m.Hosts) != 7 {
		t.Fatalf("hosts = %d, want 7 (the renamed host once)", len(m.Hosts))
	}
	window := 48 * time.Hour
	d, err := fleet.Compare(m.StateAt(old.Add(time.Hour), window), m.StateAt(now.Add(time.Hour), window), m.Agents)
	if err != nil {
		t.Fatal(err)
	}
	names := func(cs []fleet.Change) []string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Host+"/"+c.Agent)
		}
		return out
	}
	hosts := func(hs []fleet.HostChange) []string {
		var out []string
		for _, h := range hs {
			out = append(out, h.Name)
		}
		return out
	}
	check := func(what string, got, want []string) {
		t.Helper()
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %q, want %q", what, got, want)
		}
	}
	check("new untagged", names(d.NewUntagged), []string{"fresh/goose", "sloppy/aider"})
	check("resolved untagged", names(d.ResolvedUntagged), []string{"sloppy/cursor"})
	check("new foreign", names(d.NewForeign), []string{"shared/codex-cli"})
	check("now failing", names(d.NowFailing), []string{"broken/claude-code"})
	check("stopped failing", names(d.StoppedFailing), nil)
	check("went silent", hosts(d.WentSilent), []string{"gone"})
	check("added hosts", hosts(d.AddedHosts), []string{"fresh"})
	check("returned", hosts(d.Returned), nil)
	if !d.NewForeign[0].NewOwner {
		t.Errorf("partner-co was no owner of the old state: %+v", d.NewForeign[0])
	}
	if !d.NewUntagged[0].OnNewHost || d.NewUntagged[1].OnNewHost {
		t.Errorf("on new host flags: %+v", d.NewUntagged)
	}
	if d.NowFailing[0].Before != "mine" {
		t.Errorf("the tag was %q before, want mine", d.NowFailing[0].Before)
	}
	if d.OldHosts != 6 || d.NewHosts != 6 {
		t.Errorf("hosts old %d new %d, want 6 and 6", d.OldHosts, d.NewHosts)
	}
}

func TestAHostThatWasSilentAndReportsAgainReturns(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, at("a", "ht1:a", day(20, 9)), at("a", "ht1:a", day(0, 9)), at("b", "ht1:b", day(20, 9)), at("b", "ht1:b", day(1, 9)))
	_, m := refresh(t, dir)
	d, err := fleet.Compare(m.StateAt(day(10, 9), 48*time.Hour), m.StateAt(day(0, 10), 48*time.Hour), m.Agents)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Returned) != 2 || d.Returned[0].Name != "a" || d.Returned[1].Name != "b" || len(d.AddedHosts) != 0 || len(d.WentSilent) != 0 {
		t.Errorf("returned %+v added %+v silent %+v", d.Returned, d.AddedHosts, d.WentSilent)
	}
}

func TestStalenessAgainstTheWindow(t *testing.T) {
	w := 48 * time.Hour
	for age, want := range map[time.Duration]string{time.Hour: fleet.Current, 24 * time.Hour: fleet.Current, 30 * time.Hour: fleet.Late, 48 * time.Hour: fleet.Late, 49 * time.Hour: fleet.Silent} {
		if got := fleet.StaleOf(age, w); got != want {
			t.Errorf("age %v = %s, want %s", age, got, want)
		}
	}
}

func TestTrendIsTheFleetAtTheEndOfEachDay(t *testing.T) {
	dir := t.TempDir()
	write(t, dir,
		at("a", "ht1:a", day(2, 9), agent("x", fleet.Untagged, 1)),
		at("a", "ht1:a", day(0, 9), agent("x", fleet.Mine, 1)),
		at("b", "ht1:b", day(1, 9), agent("y", fleet.Invalid, 2)),
	)
	_, m := refresh(t, dir)
	tr := m.Trend(t0, 48*time.Hour, 5)
	if len(tr) != 3 {
		t.Fatalf("%d days, want 3 (the days from the first report)", len(tr))
	}
	want := []struct{ hosts, untagged, invalid, mine int }{{1, 1, 0, 0}, {2, 1, 1, 0}, {2, 0, 1, 1}}
	for i, w := range want {
		g := tr[i]
		if g.Hosts != w.hosts || g.Untagged != w.untagged || g.Invalid != w.invalid || g.Mine != w.mine {
			t.Errorf("day %s: %+v, want %+v", g.Day, g, w)
		}
	}
}

func TestGeneratedFleetHasWhatItPromises(t *testing.T) {
	dir := t.TempDir()
	err := synth.Generate(dir, synth.Config{Hosts: 60, Days: 12, End: t0, Seed: 7, Gateway: true})
	if err != nil {
		t.Fatal(err)
	}
	_, m := refresh(t, dir)
	if len(m.Hosts) != 60 {
		t.Errorf("hosts = %d, want 60: a renamed host must stay one host", len(m.Hosts))
	}
	renamed := 0
	for _, h := range m.Hosts {
		if len(h.Aliases) > 0 {
			renamed++
		}
	}
	if renamed == 0 {
		t.Error("the generator renamed no host")
	}
	if len(m.Gateway) == 0 {
		t.Error("no gateway days")
	}
}
