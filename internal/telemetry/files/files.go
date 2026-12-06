// Package files reads file telemetry for 'agent-tag reconcile': the file
// creations of Sysmon (event 11) and Microsoft Defender (DeviceFileEvents), the
// sensitive file reads of Defender (DeviceEvents, action type
// SensitiveFileRead), osquery's process_file_events and the open, create and
// write events of macOS's eslogger. The reconciler joins them with its process
// tree and the sensitive path classifier (catalog/sensitive-paths.json) to
// report secret-access (a process below an agent, or below a package manager
// running install scripts, read a credential file) and agent-config-written (a
// process that is not the agent wrote the agent's hooks, MCP servers, skills or
// rules files: the Tensorlake worm's shape) (docs/reconcile.md, "Secret access
// and agent configuration writes").
//
// What the formats record differs, and the Event says so by what it leaves
// empty. Sysmon and Defender record only creations and writes, not reads
// (Sysmon has no file read event at all); osquery's process_file_events and
// eslogger record opens, with the process id but, for osquery, no start time.
package files

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Operations of an event.
const (
	// OpWrite: the process created, overwrote, renamed to or wrote the file.
	OpWrite = "write"
	// OpRead: the process opened the file (or the product says it read it). An
	// open does not say what the process did with the file, and a few products
	// record the open of a file that is then written; the reader says so in its
	// own documentation.
	OpRead = "read"
)

// Event is one observation of a process touching a file. Zero values mean
// "not recorded".
type Event struct {
	// Source names the reader that produced the event, e.g. "sysmon-file".
	Source string    `json:"source"`
	Time   time.Time `json:"time,omitzero"`
	Op     string    `json:"op"`
	// Device is the host name as the telemetry records it, DeviceID its own id
	// for it.
	Device   string `json:"device,omitempty"`
	DeviceID string `json:"device_id,omitempty"`
	// PID, Start (the process creation time) and EntityID (Sysmon
	// ProcessGuid, Defender's process start key, ...) say which process; Image
	// is its executable and User the account it runs as.
	PID      int       `json:"pid,omitempty"`
	Start    time.Time `json:"start,omitzero"`
	EntityID string    `json:"entity_id,omitempty"`
	Image    string    `json:"image,omitempty"`
	User     string    `json:"user,omitempty"`
	// Path is the full path of the file, in the system's own spelling.
	Path string `json:"path"`
}

// ProcessKnown reports whether the event says which process made it.
func (e *Event) ProcessKnown() bool {
	return e.PID > 0 || e.EntityID != ""
}

// Reader reads one exported file and calls emit for every event in it, like
// telemetry.Reader does for process events. Records that are not file events
// of an operation the reader handles are skipped.
type Reader func(r io.Reader, emit func(Event) error) error

// Normalize trims what readers leave untidy.
func (e *Event) Normalize() {
	e.Device = strings.TrimSpace(e.Device)
	e.Image = strings.TrimSpace(e.Image)
	e.Path = strings.TrimSpace(e.Path)
	e.User = strings.TrimSpace(e.User)
}

// MaxPath bounds the path of an event, so that a hostile export cannot grow a
// report.
const MaxPath = 4096

// Validate checks what a reader must have set.
func (e *Event) Validate() error {
	switch {
	case e.Op != OpWrite && e.Op != OpRead:
		return fmt.Errorf("op must be %q or %q, not %q", OpWrite, OpRead, e.Op)
	case e.Path == "":
		return errors.New("no path")
	case len(e.Path) > MaxPath:
		return fmt.Errorf("a path longer than %d bytes", MaxPath)
	case e.Time.IsZero():
		return errors.New("no time")
	}
	return nil
}

// SourceEvents is the Source of the events ReadEvents reads when they name none.
const SourceEvents = "files"

// ReadEvents reads normalized file events, one JSON object per line (the
// "files" input format of 'agent-tag reconcile'): the Event type as it is
// written here. Blank lines are skipped. It is the format for telemetry that
// has no reader of its own: a script turns the product's export into these
// lines.
func ReadEvents(r io.Reader, emit func(Event) error) error {
	return telemetry.EachLine(r, func(n int, line []byte) error {
		var e Event
		dec := json.NewDecoder(bytes.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&e); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		if e.Source == "" {
			e.Source = SourceEvents
		}
		e.Normalize()
		if err := e.Validate(); err != nil {
			return fmt.Errorf("line %d: %w", n, err)
		}
		return emit(e)
	})
}

// parseTime reads a time of an export for the error of a reader.
func parseTime(what, s string) (time.Time, error) {
	t, err := telemetry.ParseTime(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s: %w", what, err)
	}
	return t, nil
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}
