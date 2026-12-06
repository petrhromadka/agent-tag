package fleet_test

import (
	"reflect"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
)

func compareMoments(t *testing.T, dir string, old, now time.Time) *fleet.Diff {
	t.Helper()
	_, m := refresh(t, dir)
	window := 48 * time.Hour
	d, err := fleet.Compare(m.StateAt(old.Add(time.Hour), window), m.StateAt(now.Add(time.Hour), window), m.Agents)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func changeNames(cs []fleet.Change) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.Host+"/"+c.Agent)
	}
	return out
}

// An untagged agent that restarts between the two moments has a new process id
// and start time, and is still the same untagged agent of that host.
func TestARestartedUntaggedAgentIsNeitherNewNorResolved(t *testing.T) {
	dir := t.TempDir()
	old, now := day(7, 9), day(0, 9)
	write(t, dir,
		at("dev-box", "ht1:1", old, agent("cursor", fleet.Untagged, 20), agent("claude-code", fleet.Mine, 10)),
		at("dev-box", "ht1:1", now, agent("cursor", fleet.Untagged, 21), agent("claude-code", fleet.Mine, 10)),
	)
	d := compareMoments(t, dir, old, now)
	if got := changeNames(d.NewUntagged); got != nil {
		t.Errorf("new untagged = %q, want none: the agent only restarted", got)
	}
	if got := changeNames(d.ResolvedUntagged); got != nil {
		t.Errorf("resolved untagged = %q, want none: the agent only restarted", got)
	}
	if got, want := changeNames(d.RestartedUntagged), []string{"dev-box/cursor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("restarted untagged = %q, want %q", got, want)
	}
	if fleet.Processes(d.RestartedUntagged) != 1 || d.RestartedUntagged[0].Account != "dev" {
		t.Errorf("restarted entry: %+v", d.RestartedUntagged)
	}
	if !d.Empty() {
		t.Error("a restart is not a change: the diff should be empty")
	}
}

// Restarts are paired one to one: a second untagged process of the same agent
// that the old state did not have is still new.
func TestOnlyAsManyUntaggedAgentsAsWereGoneAreRestarts(t *testing.T) {
	dir := t.TempDir()
	old, now := day(7, 9), day(0, 9)
	write(t, dir,
		at("dev-box", "ht1:1", old, agent("cursor", fleet.Untagged, 20), agent("aider", fleet.Untagged, 30)),
		at("dev-box", "ht1:1", now, agent("cursor", fleet.Untagged, 21), agent("cursor", fleet.Untagged, 22), agent("aider", fleet.Mine, 31)),
	)
	d := compareMoments(t, dir, old, now)
	if got, want := changeNames(d.NewUntagged), []string{"dev-box/cursor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("new untagged = %q, want %q (the second cursor)", got, want)
	}
	if got, want := changeNames(d.ResolvedUntagged), []string{"dev-box/aider"}; !reflect.DeepEqual(got, want) {
		t.Errorf("resolved untagged = %q, want %q (aider is gone and a tagged one runs)", got, want)
	}
	if got, want := changeNames(d.RestartedUntagged), []string{"dev-box/cursor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("restarted untagged = %q, want %q", got, want)
	}
}

// A process that was untagged and is tagged now is resolved even when another
// untagged process of the same agent started in its place.
func TestATaggedProcessIsResolvedNotARestart(t *testing.T) {
	dir := t.TempDir()
	old, now := day(7, 9), day(0, 9)
	write(t, dir,
		at("dev-box", "ht1:1", old, agent("cursor", fleet.Untagged, 20)),
		at("dev-box", "ht1:1", now, agent("cursor", fleet.Mine, 20), agent("cursor", fleet.Untagged, 25)),
	)
	d := compareMoments(t, dir, old, now)
	if got, want := changeNames(d.NewUntagged), []string{"dev-box/cursor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("new untagged = %q, want %q", got, want)
	}
	if got, want := changeNames(d.ResolvedUntagged), []string{"dev-box/cursor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("resolved untagged = %q, want %q", got, want)
	}
	if len(d.RestartedUntagged) != 0 {
		t.Errorf("restarted = %+v, want none", d.RestartedUntagged)
	}
}

// The same agent on another host is another agent.
func TestAnUntaggedAgentOnAnotherHostIsNotARestart(t *testing.T) {
	dir := t.TempDir()
	old, now := day(7, 9), day(0, 9)
	write(t, dir,
		at("one", "ht1:1", old, agent("cursor", fleet.Untagged, 20)),
		at("one", "ht1:1", now),
		at("two", "ht1:2", old),
		at("two", "ht1:2", now, agent("cursor", fleet.Untagged, 21)),
	)
	d := compareMoments(t, dir, old, now)
	if got, want := changeNames(d.NewUntagged), []string{"two/cursor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("new untagged = %q, want %q", got, want)
	}
	if got, want := changeNames(d.ResolvedUntagged), []string{"one/cursor"}; !reflect.DeepEqual(got, want) {
		t.Errorf("resolved untagged = %q, want %q", got, want)
	}
	if len(d.RestartedUntagged) != 0 {
		t.Errorf("restarted = %+v, want none", d.RestartedUntagged)
	}
}
