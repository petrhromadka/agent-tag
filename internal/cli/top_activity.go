package cli

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
	"github.com/petrhromadka/agent-tag/internal/tui"
)

// Limits of the Activity tab's reads: the first read takes the end of a file
// that is larger, and no refresh reads more than this much of one file.
const (
	activityFirstRead = 8 << 20
	activityMaxRead   = 32 << 20
)

// feedFile is one file the Activity tab follows: an action log ('agent-tag
// hook') or an OTLP JSON logs file of an agent's own OpenTelemetry export.
type feedFile struct {
	path string
	otel bool
	// off is how much of the file has been read, up to the last newline.
	off     int64
	started bool
}

// activityFeed follows the files, so that each refresh returns only what was
// appended since the last one.
type activityFeed struct {
	files []*feedFile
	// names are the base names shown on the tab.
	names []string
}

func newActivityFeed(actionLogs, otelLogs []string) *activityFeed {
	f := &activityFeed{}
	for _, p := range actionLogs {
		f.files = append(f.files, &feedFile{path: p})
	}
	for _, p := range otelLogs {
		f.files = append(f.files, &feedFile{path: p, otel: true})
	}
	for _, ff := range f.files {
		f.names = append(f.names, filepath.Base(ff.path))
	}
	return f
}

// poll returns the records appended to the files since the last call, and
// notes about files that could not be read. A file that does not exist is not
// a problem for the default action log (nothing has been recorded yet) and a
// note for one the user named.
func (f *activityFeed) poll(named map[string]bool) (recs []tui.Activity, notes []string) {
	for _, ff := range f.files {
		got, err := ff.poll()
		recs = append(recs, got...)
		if err != nil && (named[ff.path] || !os.IsNotExist(err)) {
			notes = append(notes, fmt.Sprintf("activity: %s: %v", filepath.Base(ff.path), err))
		}
	}
	return recs, notes
}

func (ff *feedFile) poll() ([]tui.Activity, error) {
	fh, err := os.Open(ff.path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	fi, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	size := fi.Size()
	if size < ff.off {
		ff.off = 0 // rotated or replaced
	}
	skipFirst := false
	switch {
	case !ff.started && size > activityFirstRead:
		ff.off, skipFirst = size-activityFirstRead, true
	case size-ff.off > activityMaxRead:
		ff.off, skipFirst = size-activityMaxRead, true
	}
	ff.started = true
	if size == ff.off {
		return nil, nil
	}
	if _, err := fh.Seek(ff.off, io.SeekStart); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(fh, size-ff.off))
	if err != nil {
		return nil, err
	}
	// Only whole lines: a line the writer has not finished is read next time.
	end := bytes.LastIndexByte(data, '\n')
	if end < 0 {
		return nil, nil
	}
	data = data[:end+1]
	ff.off += int64(len(data))
	if skipFirst {
		// The read began in the middle of a line.
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			data = data[i+1:]
		}
	}
	var out []tui.Activity
	_ = telemetry.EachLine(bytes.NewReader(data), func(_ int, line []byte) error {
		if ff.otel {
			_ = otel.Decode(line, func(res otel.Resource, rec otel.LogRecord) {
				if ev, ok := otel.Map(res, rec); ok && ev.Rec != nil && !ev.At.IsZero() {
					out = append(out, activityOf(*ev.Rec, ev.At))
				}
			})
			return nil
		}
		if rec, at, err := audit.Decode(line); err == nil {
			out = append(out, activityOf(rec, at))
		}
		return nil
	})
	return out, nil
}

// activityOf reshapes an action record for the screen.
func activityOf(r audit.Record, at time.Time) tui.Activity {
	a := tui.Activity{
		Time: at, Source: audit.SourceHook, Phase: r.Phase, Event: r.Event, Kind: r.Kind, Host: r.Host, TagID: r.TagID, LaunchID: r.LaunchID,
		SessionID: r.SessionID, CallID: r.CallID, Tool: r.Tool, Class: r.Class, Summary: r.Summary, Decision: r.Decision, Status: r.Status,
		Scope: r.Scope, ScopeBy: r.ScopeBy, ScopeMatcher: r.ScopeMatcher, ScopeDetail: r.ScopeDetail, AuthZEN: r.AuthZEN, AuthZENReason: r.AuthZENReason,
		ArgsBytes: r.ArgsBytes, Finding: r.Finding, Sensitive: r.Sensitive,
	}
	if r.Source == audit.SourceOTel {
		a.Source = audit.SourceOTel
	}
	if r.ExitCode != nil {
		a.Exit, a.HasExit = *r.ExitCode, true
	}
	return a
}
