package scan

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/launchlog"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

// LaunchLog reads the local launch log as it grows, and keeps the launch
// records of processes that still run. The launch log is self-reported: the
// reconciler uses it as a join key (the tag id of a launch whose command
// line names a tag file or a default tag, and the agent an attach named),
// never as evidence.
type LaunchLog struct {
	Path string

	file   os.FileInfo // the file read so far
	offset int64       // bytes of it read, up to the last complete line
	claims []launchlog.Record
	// starts are the start records by launch id, kept after their processes
	// have exited: a daemon that outlives its launcher is joined to its
	// launch through them (Observer).
	starts map[string]launchlog.Record
	// Problems are the lines that could not be read since the last call of
	// Update.
	Problems []string
}

// Update reads the records appended since the last call: on the first call
// the rotated log (launches.jsonl.1) and the whole log, after a rotation the
// rest of the rotated file and the new one. It keeps the records that claim
// a launch (start and attach, and the config-findings of a gate that ran for
// it) for Live, and returns every record it read.
//
// Call it before taking the snapshot that Live filters with: a record read
// before the snapshot names processes that started before it, so a process
// the snapshot lacks has exited.
func (l *LaunchLog) Update() ([]launchlog.Record, error) {
	l.Problems = nil
	fi, err := os.Stat(l.Path)
	if errors.Is(err, os.ErrNotExist) {
		l.file, l.offset = nil, 0
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var recs []launchlog.Record
	rotated := l.Path + ".1"
	switch {
	case l.file == nil:
		old, _, err := l.read(rotated, 0)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		recs = old
	case !os.SameFile(l.file, fi):
		// Rotated: the file read so far is now the .1 file.
		if ofi, err := os.Stat(rotated); err == nil && os.SameFile(ofi, l.file) {
			rest, _, err := l.read(rotated, l.offset)
			if err != nil {
				return nil, err
			}
			recs = rest
		}
		l.offset = 0
	case fi.Size() < l.offset:
		l.offset = 0 // truncated
	}
	more, n, err := l.read(l.Path, l.offset)
	if err != nil {
		return nil, err
	}
	l.file, l.offset = fi, l.offset+n
	recs = append(recs, more...)
	for _, r := range recs {
		if r.Event == launchlog.Start || r.Event == launchlog.Attach || r.Event == launchlog.ConfigFindings {
			l.claims = append(l.claims, r)
		}
		if r.Event == launchlog.Start && r.LaunchID != "" {
			l.keepStart(r)
		}
	}
	return recs, nil
}

// maxStarts bounds the start records kept for the detached-daemon join: the
// oldest launches go first.
const maxStarts = 20000

func (l *LaunchLog) keepStart(r launchlog.Record) {
	if l.starts == nil {
		l.starts = map[string]launchlog.Record{}
	}
	l.starts[r.LaunchID] = r
	if len(l.starts) <= maxStarts {
		return
	}
	var oldest string
	for id, x := range l.starts {
		if oldest == "" || x.Time < l.starts[oldest].Time {
			oldest = id
		}
	}
	delete(l.starts, oldest)
}

// Start returns the start record of a launch id.
func (l *LaunchLog) Start(id string) (launchlog.Record, bool) {
	r, ok := l.starts[id]
	return r, ok
}

// read reads the complete lines of path from offset on, and returns their
// records and the number of bytes they took.
func (l *LaunchLog) read(path string, offset int64) ([]launchlog.Record, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, 0, err
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, 0, err
	}
	// A line being appended right now is read next time.
	end := bytes.LastIndexByte(data, '\n') + 1
	var recs []launchlog.Record
	err = telemetry.EachLine(bytes.NewReader(data[:end]), func(_ int, line []byte) error {
		if chain.IsCheckpoint(line) {
			return nil // a checkpoint describes the log, not a launch
		}
		rec, err := launches.Decode(line)
		if err != nil {
			if len(l.Problems) < 100 {
				l.Problems = append(l.Problems, fmt.Sprintf("%s: skipped a line: %v", path, err))
			}
			return nil
		}
		recs = append(recs, rec)
		return nil
	})
	return recs, int64(end), err
}

// Live returns the process events of the kept launch records that name a
// process of the snapshot, and forgets the other records: their processes
// have exited, and an exited process never runs again. It also returns the
// ids of the processes those records name, whose images matter to the
// verdict.
func (l *LaunchLog) Live(s *Snapshot) ([]telemetry.ProcessEvent, map[int]bool) {
	var out []telemetry.ProcessEvent
	named := map[int]bool{}
	kept := l.claims[:0]
	for _, r := range l.claims {
		events := launches.Events(r)
		live := false
		for _, e := range events {
			if s.Live(e.PID, e.Start) {
				live = true
			}
		}
		if !live {
			continue
		}
		kept = append(kept, r)
		for _, e := range events {
			out = append(out, e)
			if s.Live(e.PID, e.Start) {
				named[e.PID] = true
			}
		}
	}
	clear(l.claims[len(kept):])
	l.claims = kept
	return out, named
}
