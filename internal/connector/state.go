package connector

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// StateVersion is the version of the checkpoint files.
const StateVersion = 1

// State is the directory where the runner keeps, per source, a checkpoint
// (how far the source has been pulled) and a spool (the normalized events
// pulled so far, as far back as the lookback reaches). Reconcile reads the
// spools, so each pull asks only for what is new, and the verdicts still
// cover the whole lookback.
type State struct {
	Dir string
}

// Checkpoint is how far a source has been pulled.
type Checkpoint struct {
	V      int    `json:"v"`
	Source string `json:"source"`
	Type   string `json:"type"`
	// Config identifies the source's configuration; a different one starts
	// over (a changed query may select different records).
	Config string `json:"config"`
	// Since is where the spool's coverage starts: every record from Since
	// to Through is in the spool. A run whose lookback reaches further back
	// (a larger --lookback) starts over, because the spool lacks the older
	// records.
	Since time.Time `json:"since"`
	// Through is the end of the last window pulled completely: every record
	// before it is in the spool, as far back as the lookback reaches.
	Through time.Time `json:"through"`
	// Updated is when the checkpoint was written.
	Updated time.Time `json:"updated"`
}

// validName limits source names to what is safe as a file name everywhere.
func validName(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("invalid name %q: use 1 to 64 letters, digits, '-', '_' or '.'", name)
	}
	for _, c := range name {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !ok {
			return fmt.Errorf("invalid name %q: use 1 to 64 letters, digits, '-', '_' or '.'", name)
		}
	}
	if strings.Trim(name, ".") == "" {
		return fmt.Errorf("invalid name %q", name)
	}
	return nil
}

func (s *State) checkpointPath(name string) string {
	return filepath.Join(s.Dir, name+".checkpoint.json")
}

// SpoolPath is the spool file of a source: normalized events, one JSON
// object per line, the "events" input format of reconcile.
func (s *State) SpoolPath(name string) string {
	return filepath.Join(s.Dir, name+".events.ndjson")
}

// Lock takes the state directory's lock, so two runs (a timer and a manual
// run) do not interleave. It fails at once when another run holds it.
func (s *State) Lock() (unlock func(), err error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	unlock, err = safefile.TryLock(filepath.Join(s.Dir, "lock"), 0o600)
	if errors.Is(err, safefile.ErrLocked) {
		return nil, fmt.Errorf("another reconcile run uses the state directory %s", s.Dir)
	}
	return unlock, err
}

// Checkpoint reads the checkpoint of a source; ok is false when there is
// none.
func (s *State) Checkpoint(name string) (cp Checkpoint, ok bool, err error) {
	b, err := os.ReadFile(s.checkpointPath(name))
	if errors.Is(err, fs.ErrNotExist) {
		return Checkpoint{}, false, nil
	}
	if err != nil {
		return Checkpoint{}, false, err
	}
	if err := json.Unmarshal(b, &cp); err != nil {
		return Checkpoint{}, false, fmt.Errorf("checkpoint of %s: %w", name, err)
	}
	if cp.V != StateVersion {
		return Checkpoint{}, false, fmt.Errorf("checkpoint of %s: unsupported version %d", name, cp.V)
	}
	return cp, true, nil
}

// eventTime is the time a spooled event is kept by: when the product
// recorded it, else when the process started.
func eventTime(e *telemetry.ProcessEvent) time.Time {
	if !e.Time.IsZero() {
		return e.Time
	}
	return e.Start
}

// Commit adds events to a source's spool, drops spooled events recorded
// before cutoff, and writes the checkpoint, in that order: a crash between
// the two leaves a spool that is ahead of its checkpoint, and the next pull
// asks for those records again, which the spool deduplicates. When reset is
// set, the old spool is discarded first (a changed configuration).
func (s *State) Commit(cp Checkpoint, events []telemetry.ProcessEvent, cutoff time.Time, reset bool) error {
	if err := validName(cp.Source); err != nil {
		return err
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	var out bytes.Buffer
	seen := map[string]bool{}
	keep := func(line []byte) {
		if seen[string(line)] {
			return
		}
		seen[string(line)] = true
		out.Write(line)
		out.WriteByte('\n')
	}
	if !reset {
		err := s.Events(cp.Source, cutoff, func(e telemetry.ProcessEvent) error {
			b, err := json.Marshal(e)
			if err != nil {
				return err
			}
			keep(b)
			return nil
		})
		if err != nil {
			return err
		}
	}
	for i := range events {
		if eventTime(&events[i]).Before(cutoff) {
			continue
		}
		b, err := json.Marshal(events[i])
		if err != nil {
			return err
		}
		keep(b)
	}
	if err := safefile.Write(s.SpoolPath(cp.Source), out.Bytes(), 0o600); err != nil {
		return err
	}
	cp.V = StateVersion
	b, err := json.MarshalIndent(cp, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(s.checkpointPath(cp.Source), append(b, '\n'), 0o600)
}

// Events reads a source's spool and calls emit for every event recorded at
// or after cutoff. A missing spool has no events.
func (s *State) Events(name string, cutoff time.Time, emit func(telemetry.ProcessEvent) error) error {
	f, err := os.Open(s.SpoolPath(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	return telemetry.ReadEvents(bufio.NewReaderSize(f, 1<<20), func(e telemetry.ProcessEvent) error {
		if eventTime(&e).Before(cutoff) {
			return nil
		}
		return emit(e)
	})
}

// Spool opens a source's spool for reading; an empty reader when there is
// none.
func (s *State) Spool(name string) (io.ReadCloser, error) {
	f, err := os.Open(s.SpoolPath(name))
	if errors.Is(err, fs.ErrNotExist) {
		return io.NopCloser(strings.NewReader("")), nil
	}
	return f, err
}
