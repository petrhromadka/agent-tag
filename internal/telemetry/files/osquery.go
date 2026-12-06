package files

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// SourceOSQuery is the Source of the events ReadOSQuery emits.
const SourceOSQuery = "osquery-file"

// ReadOSQuery reads rows of osquery's process_file_events table (Linux, from
// the audit framework), in the two forms internal/telemetry/osquery reads: the
// output of `osqueryi --json "<query>"` (one JSON array, no host: the caller
// supplies the device) and the results log of osqueryd (the event, batch and
// snapshot formats; the host is hostIdentifier, or the "hostname" decoration).
//
// The columns read are operation, pid, ppid, time (the time of the event, Unix
// seconds), executable (the process's image), path (the file; dest_path for a
// rename or a link), uid and cmdline when the query adds it. process_file_events
// names the process by its id and records no start time, so the reconciler joins
// it by process id and the time of the event: the latest process with that id
// that started no later.
//
// Operations: open and openat are reads (the table records the open, not the
// flags, so an open of a file that is then written is a read here); write,
// creat, truncate, rename and link are writes. Other operations, and the
// "removed" rows of a batch, are skipped.
//
// Sources (read 2026-12-06):
//   - https://github.com/osquery/osquery/blob/master/docs/wiki/deployment/file-integrity-monitoring.md
//     (process_file_events needs --disable_audit=false, --audit_allow_fim_events=true
//     and --audit_allow_config=true; read through ctx7);
//   - https://osquery.io/schema/ (the table's columns);
//   - the logging formats of internal/telemetry/osquery.
//
// The fixtures are synthetic; the reader has not run against a live osquery.
func ReadOSQuery(r io.Reader, emit func(Event) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	if b, _ := br.Peek(3); bytes.Equal(b, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	}
	var first byte
	for {
		c, err := br.ReadByte()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			first = c
			_ = br.UnreadByte()
			break
		}
	}
	rd := &osqReader{emit: emit}
	var err error
	if first == '[' {
		err = rd.array(br)
	} else {
		err = telemetry.EachLine(br, rd.line)
	}
	if err != nil {
		return err
	}
	if rd.records > 0 && !rd.recognized {
		return fmt.Errorf("not osquery output: none of the %d records is a result log line or a table row", rd.records)
	}
	return nil
}

type osqReader struct {
	emit       func(Event) error
	records    int
	recognized bool
}

type osqHost struct {
	device, deviceID string
	logged           time.Time
}

func osqDecode(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func (rd *osqReader) line(n int, b []byte) error {
	v, err := osqDecode(b)
	if err != nil {
		return fmt.Errorf("line %d: %w", n, err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("line %d: not a JSON object", n)
	}
	rd.records++
	return rd.record(obj)
}

func (rd *osqReader) array(br *bufio.Reader) error {
	dec := json.NewDecoder(br)
	dec.UseNumber()
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("record 1: %w", err)
	}
	for n := 1; dec.More(); n++ {
		var v any
		if err := dec.Decode(&v); err != nil {
			return fmt.Errorf("record %d: %w", n, err)
		}
		obj, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("record %d: not a JSON object", n)
		}
		rd.records++
		if err := rd.record(obj); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("the JSON array is not closed: %w", err)
	}
	return nil
}

func osqHostOf(obj map[string]any) osqHost {
	h := osqHost{device: osqStr(obj["hostIdentifier"])}
	if dec, ok := obj["decorations"].(map[string]any); ok {
		if name := osqStr(dec["hostname"]); name != "" {
			h.deviceID, h.device = h.device, name
		}
	}
	if u := osqStr(obj["unixTime"]); u != "" {
		if t, err := telemetry.ParseTime(u); err == nil {
			h.logged = t
		}
	}
	return h
}

func (rd *osqReader) record(obj map[string]any) error {
	h := osqHostOf(obj)
	switch {
	case isObj(obj["diffResults"]):
		rd.recognized = true
		return rd.rows(h, obj["diffResults"].(map[string]any)["added"])
	case isArr(obj["snapshot"]):
		rd.recognized = true
		return rd.rows(h, obj["snapshot"])
	case isObj(obj["columns"]):
		rd.recognized = true
		if osqStr(obj["action"]) == "removed" {
			return nil
		}
		return rd.row(h, obj["columns"].(map[string]any))
	case looksLikeFileRow(obj):
		rd.recognized = true
		return rd.row(h, obj)
	}
	return nil
}

func isObj(v any) bool { _, ok := v.(map[string]any); return ok }
func isArr(v any) bool { _, ok := v.([]any); return ok }

func (rd *osqReader) rows(h osqHost, v any) error {
	list, _ := v.([]any)
	for _, e := range list {
		if cols, ok := e.(map[string]any); ok {
			if err := rd.row(h, cols); err != nil {
				return err
			}
		}
	}
	return nil
}

// looksLikeFileRow: a row of process_file_events has an operation and a path
// next to the process id.
func looksLikeFileRow(cols map[string]any) bool {
	_, op := cols["operation"]
	_, p := cols["path"]
	_, pid := cols["pid"]
	return op && p && pid
}

func (rd *osqReader) row(h osqHost, cols map[string]any) error {
	if !looksLikeFileRow(cols) {
		return nil
	}
	var op string
	switch strings.ToLower(osqStr(cols["operation"])) {
	case "open", "openat", "open_by_handle_at":
		op = OpRead
	case "write", "creat", "truncate", "ftruncate", "rename", "renameat", "link", "symlink":
		op = OpWrite
	default:
		return nil
	}
	e := Event{Source: SourceOSQuery, Op: op, Device: h.device, DeviceID: h.deviceID, Image: osqStr(cols["executable"]), Path: osqStr(cols["path"])}
	if d := osqStr(cols["dest_path"]); d != "" && op == OpWrite {
		e.Path = d // a rename or a link names the new file in dest_path
	}
	if pid, err := strconv.Atoi(osqStr(cols["pid"])); err == nil && pid > 0 {
		e.PID = pid
	}
	if !e.ProcessKnown() {
		return nil
	}
	if uid := osqStr(cols["uid"]); uid != "" {
		e.User = uid
		if name := osqStr(cols["username"]); name != "" {
			e.User = name
		}
	}
	if s := osqStr(cols["time"]); s != "" {
		if t, err := telemetry.ParseTime(s); err == nil {
			e.Time = t
		}
	}
	if e.Time.IsZero() {
		e.Time = h.logged
	}
	e.Normalize()
	if e.Path == "" || e.Time.IsZero() {
		return nil
	}
	return rd.emit(e)
}

func osqStr(v any) string {
	switch v := v.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	}
	return ""
}
