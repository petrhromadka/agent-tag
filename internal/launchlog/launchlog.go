// Package launchlog appends one JSON line per launch event (start, stop,
// refused) to a local file. Log shippers (Elastic Agent, Wazuh, Azure
// Monitor Agent, Splunk, Fluent Bit) can collect it, and the records carry
// the process facts an EDR records too, so the two can be joined.
package launchlog

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/petrhromadka/agent-tag/internal/proc"
)

// EnvPath overrides the launch log file.
const EnvPath = "AGENT_TAG_LAUNCH_LOG"

// Version is the record format version.
const Version = 1

// maxSize is the size at which the log is rotated to "<path>.1".
const maxSize = 10 << 20

// Event types.
const (
	Start   = "start"
	Stop    = "stop"
	Refused = "refused"
)

// Path returns $AGENT_TAG_LAUNCH_LOG, or launches.jsonl next to the marker
// directory (".../agent-tag/launches.jsonl" for the default directories).
func Path(markerDir string) string {
	if v := os.Getenv(EnvPath); v != "" {
		return v
	}
	return filepath.Join(filepath.Dir(markerDir), "launches.jsonl")
}

// Record is one line of the launch log. Times are RFC 3339 UTC; process
// start times have sub-second precision.
type Record struct {
	V             int        `json:"v"`
	Event         string     `json:"event"`
	Time          string     `json:"time"`
	LaunchID      string     `json:"launch_id,omitempty"`
	TagID         string     `json:"tag_id,omitempty"`
	KID           string     `json:"kid,omitempty"`
	Owner         string     `json:"owner,omitempty"`
	Agent         string     `json:"agent,omitempty"`
	Kind          string     `json:"kind,omitempty"`
	Host          string     `json:"host,omitempty"`
	User          *proc.User `json:"user,omitempty"`
	LauncherPID   int        `json:"launcher_pid,omitempty"`
	LauncherStart string     `json:"launcher_start,omitempty"`
	ChildPID      int        `json:"child_pid,omitempty"`
	ChildStart    string     `json:"child_start,omitempty"`
	Command       string     `json:"command,omitempty"`
	ExePath       string     `json:"exe_path,omitempty"`
	ExeSHA256     string     `json:"exe_sha256,omitempty"`
	ExeSigner     string     `json:"exe_signer,omitempty"`
	ScriptPath    string     `json:"script_path,omitempty"`
	ScriptSHA256  string     `json:"script_sha256,omitempty"`
	ExitCode      *int       `json:"exit_code,omitempty"`
	Reason        string     `json:"reason,omitempty"`
}

// Append writes r as one line. The file is created with mode 0600 (and its
// directory with 0700) and rotated once it exceeds 10 MiB.
func Append(path string, r Record) error {
	r.V = Version
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if fi, err := os.Stat(path); err == nil && fi.Size() >= maxSize {
		if err := os.Rename(path, path+".1"); err != nil {
			return err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	// One write per record keeps concurrent launchers from interleaving lines.
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
