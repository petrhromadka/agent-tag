package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/policy"
	"github.com/petrhromadka/agent-tag/internal/proc"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

type listedTag struct {
	tagInfo
	Status string `json:"status"`
}

// Marker states reported by list. Only "running" means the marker was
// written by a live agent-tag launcher; the owner and agent of the others are
// whatever the file claims.
const (
	stateRunning    = "running"
	stateStale      = "stale"
	stateUnverified = "unverified"
)

type listedAgent struct {
	TagID       string `json:"tag_id"`
	KID         string `json:"kid"`
	Owner       string `json:"owner"`
	Agent       string `json:"agent"`
	Command     string `json:"command"`
	LaunchID    string `json:"launch_id,omitempty"`
	LauncherPID int    `json:"launcher_pid"`
	Started     string `json:"started"`
	State       string `json:"state"`
	Reason      string `json:"reason,omitempty"`
	Marker      string `json:"marker"`
}

func (a *App) list(args []string) int {
	fs, home := a.flags("list")
	tags := fs.Bool("tags", false, "list issued tags and their status instead of running agents")
	asJSON := fs.Bool("json", false, "print JSON")
	prune := fs.Bool("prune", false, "remove stale markers left by launchers that died")
	pos, code, ok := parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 {
		a.errorf("list takes no arguments")
		return exitUsage
	}
	if *tags {
		return a.listTags(*home, *asJSON)
	}
	dir, err := marker.Dir()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	entries, err := marker.Scan(dir)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	self, selfErr := proc.ExeSHA256(os.Getpid())
	launchers := map[string]bool{}
	if selfErr == nil {
		launchers[self] = true
	}
	if pol, err := policy.Load(); err != nil {
		a.errorf("note: %v", err)
	} else if pol != nil {
		for _, h := range pol.LauncherHashes {
			launchers[h] = true
		}
	}
	out := []listedAgent{}
	for _, e := range entries {
		state, reason := checkLauncher(e, launchers, selfErr)
		if state == stateStale && *prune {
			_ = marker.Remove(e.Path)
			continue
		}
		out = append(out, listedAgent{
			TagID: e.TagID, KID: e.KID, Owner: e.Owner, Agent: e.Agent, Command: e.Command, LaunchID: e.LaunchID,
			LauncherPID: e.LauncherPID, Started: e.Started, State: state, Reason: reason, Marker: e.Path,
		})
	}
	if *asJSON {
		return a.printJSON(out)
	}
	if len(out) == 0 {
		fmt.Fprintf(a.Stderr, "no tagged agents running (marker directory: %s)\n", dir)
		return exitOK
	}
	w := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TAG ID\tOWNER\tAGENT\tCOMMAND\tPID\tSTARTED\tSTATE")
	for _, e := range out {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%s\n", e.TagID, e.Owner, e.Agent, e.Command, e.LauncherPID, e.Started, e.State)
	}
	_ = w.Flush()
	for _, e := range out {
		if e.Reason != "" {
			fmt.Fprintf(a.Stdout, "%s (pid %d) is %s: %s\n", e.TagID, e.LauncherPID, e.State, e.Reason)
		}
	}
	return exitOK
}

// checkLauncher decides whether the process a marker names is the agent-tag
// launcher that wrote it: alive, started when the marker says, and running
// the same agent-tag binary as this command or one whose SHA-256 the machine
// policy lists in launcher_hashes. Anything can write a marker file, so a
// marker that fails these checks is reported as unverified and its owner is
// only a claim.
func checkLauncher(e marker.Entry, launchers map[string]bool, selfErr error) (state, reason string) {
	if !e.Alive {
		return stateStale, "the launcher process has exited"
	}
	if e.LauncherStart == "" {
		return stateUnverified, "the marker has no launch metadata (written by an older or a foreign launcher)"
	}
	recorded, err := time.Parse(time.RFC3339Nano, e.LauncherStart)
	if err != nil {
		return stateUnverified, "the marker's launcher_start is not a valid time"
	}
	started, err := proc.StartTime(e.LauncherPID)
	if err != nil {
		return stateUnverified, fmt.Sprintf("cannot read the start time of process %d: %v", e.LauncherPID, err)
	}
	if !proc.SameStart(started, recorded) {
		return stateUnverified, fmt.Sprintf("process %d started at %s, not at %s: it is not the launcher that wrote this marker (pid reused?)",
			e.LauncherPID, marker.Precise(started), e.LauncherStart)
	}
	if len(launchers) == 0 {
		return stateUnverified, fmt.Sprintf("cannot hash this agent-tag binary: %v", selfErr)
	}
	h, err := proc.ExeSHA256(e.LauncherPID)
	if err != nil {
		return stateUnverified, fmt.Sprintf("cannot read the executable of process %d: %v", e.LauncherPID, err)
	}
	if !launchers[h] {
		return stateUnverified, fmt.Sprintf("process %d is not running this agent-tag binary or one the machine policy accepts", e.LauncherPID)
	}
	return stateRunning, ""
}

func (a *App) listTags(home string, asJSON bool) int {
	s, ok := a.open(home)
	if !ok {
		return exitInvalid
	}
	v, err := a.loadVerifier(s, nil, nil)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	tags, err := s.Tags()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	host, _ := os.Hostname()
	now := time.Now()
	out := []listedTag{}
	for _, t := range tags {
		status := "valid"
		if _, err := v.verify(t.Token, host, now); err != nil {
			status = statusOf(err)
		}
		out = append(out, listedTag{tagInfo: *infoOf(t), Status: status})
	}
	if asJSON {
		return a.printJSON(out)
	}
	if len(out) == 0 {
		fmt.Fprintf(a.Stderr, "no tags in %s\n", s.Root)
		return exitOK
	}
	w := tabwriter.NewWriter(a.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "TAG ID\tOWNER\tAGENT\tEXPIRES\tSTATUS")
	for _, t := range out {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", t.ID, t.Owner, t.Agent, t.Expires, t.Status)
	}
	_ = w.Flush()
	return exitOK
}

func statusOf(err error) string {
	switch {
	case errors.Is(err, tag.ErrExpired):
		return "expired"
	case errors.Is(err, tag.ErrRevoked):
		return "revoked"
	case errors.Is(err, tag.ErrUntrustedKey):
		return "untrusted"
	case errors.Is(err, tag.ErrHostNotAllow):
		return "other-host"
	case errors.Is(err, tag.ErrNotYetValid):
		return "not-yet-valid"
	case errors.Is(err, tag.ErrOldVersion):
		return "old-format"
	case errors.Is(err, ErrRevocationsRequired):
		return "no-current-revocations"
	default:
		return "invalid"
	}
}

func (a *App) printJSON(v any) int {
	enc := json.NewEncoder(a.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	return exitOK
}
