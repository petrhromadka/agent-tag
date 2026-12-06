package files

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// SourceESLogger is the Source of the events ReadESLogger emits.
const SourceESLogger = "eslogger"

// ReadESLogger reads the JSON lines that macOS's eslogger writes for the
// events open, create, write and rename (`sudo eslogger open create write
// rename > events.jsonl`). eslogger names no host: the caller supplies the
// device (reconcile --device).
//
// A line is an es_message_t as JSON: "time" (RFC 3339), "event_type", "event"
// with one member named after the event, and "process" with "audit_token"
// (pid), "ppid", "executable.path" and "start_time". The file of an open is
// event.open.file.path and its flags event.open.fflag (the open(2) flag
// FWRITE, 0x2, makes the open a write; without it the open is a read); of a
// write event.write.target.path; of a create event.create.destination, which
// is an existing file (existing_file.path) or a directory and a file name
// (new_path.dir.path, new_path.filename); of a rename
// event.rename.destination, in the same two forms.
//
// An open does not say what the process did with the file. eslogger notes that
// its output is not a stable interface; the member names are those of the
// Endpoint Security C structs, which eslogger writes as they are.
//
// Sources (read 2026-12-06):
//   - https://developer.apple.com/documentation/endpointsecurity/es_message_t
//     and es_event_open_t (the structs eslogger renders);
//   - https://objective-see.org/blog/blog_0x89.html (2026-08-23: a
//     `eslogger open` line, event.open.file.path and process.executable.path);
//   - https://rdowd.com/de-mystifying-endpoint-security-messages/ (2025-12-29: the
//     anatomy of es_message_t, process and event members).
//
// The fixtures are synthetic; the reader has not run against a live Mac.
func ReadESLogger(r io.Reader, emit func(Event) error) error {
	return telemetry.EachLine(r, func(n int, line []byte) error {
		var m esMessage
		dec := json.NewDecoder(bytes.NewReader(line))
		if err := dec.Decode(&m); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		e := Event{Source: SourceESLogger, Image: m.Process.Executable.Path}
		switch {
		case m.Event.Open != nil:
			e.Path, e.Op = m.Event.Open.File.Path, OpRead
			if m.Event.Open.FFlag&0x2 != 0 {
				e.Op = OpWrite
			}
		case m.Event.Write != nil:
			e.Path, e.Op = m.Event.Write.Target.Path, OpWrite
		case m.Event.Create != nil:
			e.Path, e.Op = m.Event.Create.Destination.path(), OpWrite
		case m.Event.Rename != nil:
			e.Path, e.Op = m.Event.Rename.Destination.path(), OpWrite
		default:
			return nil
		}
		if e.Path == "" {
			return nil
		}
		e.PID = m.Process.AuditToken.PID
		if s := string(m.Process.StartTime); s != "" && s != "null" {
			if t, err := telemetry.ParseTime(strings.Trim(s, `"`)); err == nil {
				e.Start = t
			}
		}
		if !e.ProcessKnown() {
			return fmt.Errorf("line %d: the event names no process (no process.audit_token.pid)", n)
		}
		var err error
		if e.Time, err = parseTime(fmt.Sprintf("line %d: time", n), m.Time); err != nil {
			return err
		}
		e.Normalize()
		return emit(e)
	})
}

type esMessage struct {
	Time    string `json:"time"`
	Process struct {
		AuditToken struct {
			PID int `json:"pid"`
		} `json:"audit_token"`
		Executable struct {
			Path string `json:"path"`
		} `json:"executable"`
		StartTime json.RawMessage `json:"start_time"`
	} `json:"process"`
	Event struct {
		Open *struct {
			File  esFile `json:"file"`
			FFlag int    `json:"fflag"`
		} `json:"open"`
		Write *struct {
			Target esFile `json:"target"`
		} `json:"write"`
		Create *struct {
			Destination esDestination `json:"destination"`
		} `json:"create"`
		Rename *struct {
			Destination esDestination `json:"destination"`
		} `json:"rename"`
	} `json:"event"`
}

type esFile struct {
	Path string `json:"path"`
}

// esDestination is the destination of a create or a rename: a file that
// exists, or a file name in a directory.
type esDestination struct {
	ExistingFile *esFile `json:"existing_file"`
	NewPath      *struct {
		Dir      esFile `json:"dir"`
		Filename string `json:"filename"`
	} `json:"new_path"`
}

func (d esDestination) path() string {
	switch {
	case d.ExistingFile != nil:
		return d.ExistingFile.Path
	case d.NewPath != nil && d.NewPath.Filename != "":
		return strings.TrimRight(d.NewPath.Dir.Path, "/") + "/" + d.NewPath.Filename
	}
	return ""
}
