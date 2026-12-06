package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/fleet"
	"github.com/petrhromadka/agent-tag/internal/hostid"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// snapshot scans this machine and writes the verdicts as one timestamped,
// host-named file into a fleet directory.
func (a *App) snapshot(args []string) int {
	fs, home := a.flags("snapshot")
	out := fs.String("out", "", "fleet directory to write the snapshot into (required); it is created when it does not exist")
	deviceID := fs.String("device-id", "", "stable id of this host, instead of the machine id (also $"+hostid.EnvVar+"); a host with an id stays one host when it is renamed")
	hostName := fs.String("host", "", "name of this host in the snapshot (default the host name)")
	flat := fs.Bool("flat", false, "write the file into --out itself, not into a directory named after the host")
	asJSON := a.jsonFlag(fs)
	tf := addTrackerFlags(fs, home)
	pos, code, ok := a.parse(fs, args)
	if !ok {
		return code
	}
	if len(pos) != 0 || *out == "" {
		a.failf("give the directory the snapshot goes to, for example: agent-tag snapshot --out /srv/fleet", "snapshot needs --out")
		return exitUsage
	}
	id, source, err := hostid.Local(*deviceID)
	if err != nil {
		a.errorf("note: %v: the snapshot has no device id, so a renamed host will count as a new one (set --device-id or $%s)", err, hostid.EnvVar)
	}
	t, code, ok := a.newTracker(tf)
	if !ok {
		return code
	}
	now := time.Now().UTC()
	res, err := t.scan(now)
	if err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	for _, n := range res.notes {
		a.errorf("note: %s", n)
	}
	host := strings.TrimSpace(*hostName)
	if host == "" {
		host = t.device
	}
	rep := res.rep
	// The reconciler names a device in lower case; the rows of this machine
	// carry its stable id, so a fleet view can tell it from a renamed twin.
	for i := range rep.Processes {
		rep.Processes[i].Device = strings.ToLower(host)
		rep.Processes[i].DeviceID = id
	}
	rep.Snapshot = &reconcile.SnapshotInfo{
		Time: res.snap.Time.UTC().Format(time.RFC3339), Host: host, DeviceID: id, DeviceIDSource: source, Version: a.Version,
	}

	dir := *out
	if !*flat {
		dir = filepath.Join(dir, fleet.HostDir(host))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // a fleet directory is shared: the dashboard and the transport read it as another account, and a snapshot holds no secret
		a.errorf("%v", err)
		return exitInvalid
	}
	path := filepath.Join(dir, fleet.SnapshotFileName(host, res.snap.Time))
	if err := writeAtomic(path, rep.WriteJSON); err != nil {
		a.errorf("%v", err)
		return exitInvalid
	}
	c := rep.Counts
	if *asJSON {
		return a.printJSON(struct {
			Path           string           `json:"path"`
			Time           string           `json:"time"`
			Host           string           `json:"host"`
			DeviceID       string           `json:"device_id,omitempty"`
			DeviceIDSource string           `json:"device_id_source,omitempty"`
			Counts         reconcile.Counts `json:"counts"`
		}{path, rep.Snapshot.Time, host, id, source, c})
	}
	st := a.outStyle()
	fmt.Fprintf(a.Stdout, "%s %s\n", st.green("wrote"), path)
	fmt.Fprintf(a.Stdout, "%d agents on %s: %d verified, %d other owner, %d claim invalid, %d untagged\n", c.Agents, host, c.Verified, c.OtherOwner, c.ClaimInvalid, c.Untagged)
	if id == "" {
		fmt.Fprintf(a.Stdout, "no device id: a renamed host will count as a new one\n")
	} else {
		fmt.Fprintf(a.Stdout, "device id %s (%s)\n", id, source)
	}
	return exitOK
}

// writeAtomic writes a file so that a reader (rsync, a share, the dashboard)
// never sees half of it: into a hidden temporary file of the same directory,
// then renamed. The fleet view ignores hidden files.
func writeAtomic(path string, write func(w io.Writer) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".snapshot-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := write(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(0o644); err != nil && runtime.GOOS != "windows" {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
