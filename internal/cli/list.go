package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/petrhromadka/agent-tag/internal/marker"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

type listedTag struct {
	tagInfo
	Status string `json:"status"`
}

type listedAgent struct {
	TagID       string `json:"tag_id"`
	KID         string `json:"kid"`
	Owner       string `json:"owner"`
	Agent       string `json:"agent"`
	Command     string `json:"command"`
	LauncherPID int    `json:"launcher_pid"`
	Started     string `json:"started"`
	State       string `json:"state"`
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
	out := []listedAgent{}
	for _, e := range entries {
		state := "running"
		if !e.Alive {
			state = "stale"
			if *prune {
				_ = marker.Remove(e.Path)
				continue
			}
		}
		out = append(out, listedAgent{
			TagID: e.TagID, KID: e.KID, Owner: e.Owner, Agent: e.Agent, Command: e.Command,
			LauncherPID: e.LauncherPID, Started: e.Started, State: state, Marker: e.Path,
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
	return exitOK
}

func (a *App) listTags(home string, asJSON bool) int {
	s, ok := a.open(home)
	if !ok {
		return exitInvalid
	}
	trust, err := s.Trust()
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	revs, err := s.Revocations(trust)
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
	out := []listedTag{}
	for _, t := range tags {
		status := "valid"
		if _, err := tag.Verify(t.Token, trust, tag.VerifyOptions{Host: host, Revocations: revs}); err != nil {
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
