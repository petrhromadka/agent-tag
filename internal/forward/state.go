// Package forward follows the launch log, the action log and the gateway log
// of agent-tag and hands their records, as SIEM events, to an event target
// (Splunk HEC, the Sentinel Logs Ingestion API, syslog, OTLP/HTTP): the engine
// of 'agent-tag forward'.
//
// It keeps one cursor per log and per target. A cursor is where the forwarder
// stands in the chain of the log (docs/audit.md): the file and the byte offset
// after the last line it dealt with, that line's seq and its hash. The cursor
// moves only after the target has accepted the records before it, and is
// written to disk (atomically) at once, so a restart, a kill or a reboot
// resumes at the first record the target has not accepted: no record is sent
// twice except when the process dies between the target's acknowledgement and
// the write of the cursor, a window of one batch (the events carry event_id, the
// same for the same record, so a search can deduplicate).
//
// The forwarder checks the chain as it reads: every record's seq must be the
// one after the record before it, and its prev must be that record's hash. A
// record that does not link (edited, deleted, reordered or added by something
// else), a log that is shorter than the cursor or does not hold the line the
// cursor stands after, and a gap that rotation left are a chain break: the
// forwarder sends what comes before it, stops, says where, and does not continue
// until a person has looked and given --accept-break. It follows rotation: the
// cursor finds its line in path.1, path.2 and so on when the log has moved.
package forward

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// StateVersion is the version of the state file.
const StateVersion = 1

// DirName is the directory of the state files, in the state directory.
const DirName = "forward"

// Position is where the forwarder stands in one log.
type Position struct {
	// File is the suffix of the file the line is in: "" for the log itself,
	// ".1", ".2" for the rotated files. Rotation renames the file, so the
	// forwarder looks for the line in every file when this one does not hold it.
	File string `json:"file,omitempty"`
	// Offset is the byte offset after the last line dealt with.
	Offset int64 `json:"offset"`
	// Seq is that line's number in the chain (0: it has none) and Head the
	// SHA-256 of its text, which the next record's prev must be.
	Seq  uint64 `json:"seq"`
	Head string `json:"head,omitempty"`
	// Skip is the number of events of the line after the cursor that the
	// target has already accepted (a line of the launch log makes a verdict and
	// its findings; a batch may end between them).
	Skip int `json:"skip,omitempty"`
}

// Fresh reports a position that has dealt with no line.
func (p Position) Fresh() bool { return p.Head == "" && p.Offset == 0 && p.Seq == 0 && p.File == "" }

// LogState is the cursor of one log and what became of it.
type LogState struct {
	Path string `json:"path"`
	Position
	// Sent is the number of events the target accepted from this log.
	Sent uint64 `json:"sent"`
}

// Break is a chain break the forwarder stopped at.
type Break struct {
	Log string `json:"log"`
	// Seq is the number of the record that does not link (0 when the break
	// is that the cursor's own line is gone).
	Seq    uint64    `json:"seq,omitempty"`
	File   string    `json:"file,omitempty"`
	Detail string    `json:"detail"`
	At     time.Time `json:"at"`
	// Accepted is set when a person gave --accept-break and the forwarder went on.
	Accepted bool `json:"accepted,omitempty"`
}

// State is everything the forwarder remembers about one target.
type State struct {
	V      int    `json:"v"`
	Target string `json:"target"`
	Type   string `json:"type"`
	// Config identifies the target's configuration when the cursors were
	// written; a different one is reported, the cursors are kept.
	Config string               `json:"config"`
	Logs   map[string]*LogState `json:"logs"`
	// LastSuccess is when the target last accepted events; LastError and
	// LastErrorAt say the last failure and are cleared by the next success.
	LastSuccess time.Time `json:"last_success,omitempty"`
	LastError   string    `json:"last_error,omitempty"`
	LastErrorAt time.Time `json:"last_error_at,omitempty"`
	// Dropped counts events the target could not send because they were larger
	// than its limit.
	Dropped uint64 `json:"dropped,omitempty"`
	// Break is the chain break the forwarder stopped at, or the last one a
	// person accepted.
	Break *Break `json:"break,omitempty"`
	// Updated is when the file was written.
	Updated time.Time `json:"updated"`
}

// Path returns the state file of a target.
func Path(root, target string) string { return filepath.Join(root, DirName, target+".json") }

// ValidName limits a target's name to what is safe as a file name everywhere
// (the connector configuration allows more).
func ValidName(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("invalid target name %q: use 1 to 64 letters, digits, '-', '_' or '.'", name)
	}
	for _, c := range name {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !ok || name == "." || name == ".." {
			return fmt.Errorf("invalid target name %q: use 1 to 64 letters, digits, '-', '_' or '.'", name)
		}
	}
	return nil
}

// Load reads the state of a target; ok is false when there is none yet.
func Load(root, target string) (st *State, ok bool, err error) {
	b, err := os.ReadFile(Path(root, target))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, false, fmt.Errorf("%s: %w", Path(root, target), err)
	}
	if s.V != StateVersion {
		return nil, false, fmt.Errorf("%s: unsupported version %d", Path(root, target), s.V)
	}
	if s.Logs == nil {
		s.Logs = map[string]*LogState{}
	}
	return &s, true, nil
}

// Save writes the state atomically.
func Save(root string, s *State) error {
	s.V = StateVersion
	s.Updated = time.Now().UTC().Truncate(time.Second)
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(root, DirName), 0o700); err != nil {
		return err
	}
	return safefile.Write(Path(root, s.Target), append(b, '\n'), 0o600)
}

// Lock takes the lock of a target's state, so two forwarders do not feed the
// same sink from the same cursor. It fails at once when one runs.
func Lock(root, target string) (unlock func(), err error) {
	unlock, err = safefile.TryLock(filepath.Join(root, DirName, target+".lock"), 0o600)
	if errors.Is(err, safefile.ErrLocked) {
		return nil, fmt.Errorf("another 'agent-tag forward' already feeds %s", target)
	}
	return unlock, err
}

// Targets lists the targets that have a state file, sorted.
func Targets(root string) []string {
	files, _ := safefile.List(filepath.Join(root, DirName), "", ".json")
	var out []string
	for _, f := range files {
		name := filepath.Base(f)
		out = append(out, name[:len(name)-len(".json")])
	}
	return out
}
