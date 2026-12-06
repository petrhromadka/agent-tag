// Package osquery reads process execution events exported from osquery: the
// Linux Audit table process_events and the macOS EndpointSecurity table
// es_process_events.
//
// Two export forms are read, and told apart by the first character of the
// input:
//
//   - the output of `osqueryi --json "<query>"`: one JSON array of rows (every
//     value a string). It names no host, so the events carry no device and
//     the caller supplies one (reconcile --device).
//   - the results log of osqueryd (filesystem logger, one JSON object per
//     line): the event format ("columns" and "action"), the batch format
//     ("diffResults" with "added" and "removed") and the snapshot format
//     ("snapshot"). The host is the line's hostIdentifier, or the
//     "hostname" decoration when the configuration adds one.
//
// What a row must hold, and what it maps to (see docs/reconcile.md for the
// queries that produce it, and the limits of the data): pid, time (the exec time, Unix seconds), parent,
// path, cmdline, uid and, when the query joins the hash and users tables,
// sha256, sha1 and username. Neither process table records a file hash, so
// the shipped query joins the hash table, which hashes the file when the query
// runs and not at exec. Rows of es_process_events carry the code signature
// facts signing_id, team_id, platform_binary, cdhash and codesigning_flags.
//
// An exec replaces the image of a process but keeps its pid, so one process
// appears as several rows. Rows of one pid and parent whose times are at most
// two seconds apart (the merge tolerance of the reconciler) are one chain:
// every row of the chain gets the time of the first as the process start, and
// the later rows, which carry the later images, win the image facts.
//
// Records that are not process executions (other tables of the same log,
// "removed" rows, the fork and exit rows of es_process_events, the fork,
// vfork and clone rows of newer process_events schemas) are skipped.
//
// Sources, read on 2026-12-04:
//   - osquery logging formats (event, batch, snapshot):
//     https://github.com/osquery/osquery/blob/master/docs/wiki/deployment/logging.md
//   - osqueryi --json output:
//     https://github.com/osquery/osquery/blob/master/docs/wiki/introduction/using-osqueryi.md
//   - table definitions of process_events, es_process_events and hash:
//     https://github.com/osquery/osquery/blob/master/specs/posix/process_events.table
//     https://github.com/osquery/osquery/blob/master/specs/darwin/es_process_events.table
//     https://github.com/osquery/osquery/blob/master/specs/hash.table
//   - the codesigning_flags semantics:
//     https://github.com/osquery/osquery/blob/master/osquery/events/darwin/es_utils.cpp
//   - process auditing:
//     https://github.com/osquery/osquery/blob/master/docs/wiki/deployment/process-auditing.md
package osquery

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

// Source is the Source of the events this package emits.
const Source = "osquery"

// chainGap is the largest gap between two exec rows of one pid and parent
// that still counts as the same process.
const chainGap = 2 * time.Second

// Read reads an osquery export and emits one event per process execution.
func Read(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	if b, _ := br.Peek(3); bytes.Equal(b, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	}
	first, err := firstNonSpace(br)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err != nil {
		return err
	}
	rd := &reader{emit: emit, chains: map[chainKey][]*span{}}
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

func firstNonSpace(br *bufio.Reader) (byte, error) {
	for {
		c, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		}
		return c, br.UnreadByte()
	}
}

type chainKey struct {
	device    string
	pid, ppid int
}

// span is one exec chain: the times of its first and last row.
type span struct{ first, last time.Time }

type reader struct {
	emit       func(telemetry.ProcessEvent) error
	chains     map[chainKey][]*span
	records    int
	recognized bool
}

// host is what a result log line says about where it came from.
type host struct {
	device, deviceID string
	logged           time.Time // unixTime of the line: when the query ran
}

func decode(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func (rd *reader) line(n int, b []byte) error {
	v, err := decode(b)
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

// array reads the JSON array of `osqueryi --json`.
func (rd *reader) array(br *bufio.Reader) error {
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

func hostOf(obj map[string]any) host {
	h := host{device: str(obj["hostIdentifier"])}
	if dec, ok := obj["decorations"].(map[string]any); ok {
		if name := str(dec["hostname"]); name != "" {
			h.deviceID, h.device = h.device, name
		}
	}
	if u := str(obj["unixTime"]); u != "" {
		if t, err := telemetry.ParseTime(u); err == nil {
			h.logged = t
		}
	}
	return h
}

// record handles one result log line, or one row of osqueryi.
func (rd *reader) record(obj map[string]any) error {
	h := hostOf(obj)
	switch {
	case isObject(obj["diffResults"]):
		rd.recognized = true
		diff := obj["diffResults"].(map[string]any)
		return rd.rows(h, diff["added"]) // "removed" rows are not events
	case isArray(obj["snapshot"]):
		rd.recognized = true
		return rd.rows(h, obj["snapshot"])
	case isObject(obj["columns"]):
		rd.recognized = true
		if str(obj["action"]) == "removed" {
			return nil
		}
		return rd.row(h, obj["columns"].(map[string]any))
	case looksLikeRow(obj):
		rd.recognized = true
		return rd.row(h, obj)
	}
	return nil
}

func isObject(v any) bool { _, ok := v.(map[string]any); return ok }
func isArray(v any) bool  { _, ok := v.([]any); return ok }

func (rd *reader) rows(h host, v any) error {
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

// looksLikeRow reports whether a table row is a process execution: both
// tables have pid, time and parent, and process_events has cmdline.
func looksLikeRow(cols map[string]any) bool {
	_, pid := cols["pid"]
	_, tm := cols["time"]
	_, parent := cols["parent"]
	_, cmd := cols["cmdline"]
	return pid && tm && (parent || cmd)
}

func (rd *reader) row(h host, cols map[string]any) error {
	if !looksLikeRow(cols) {
		return nil
	}
	if t, ok := cols["event_type"]; ok && str(t) != "exec" {
		return nil // es_process_events also records fork and exit
	}
	switch str(cols["syscall"]) {
	case "fork", "vfork", "clone":
		return nil
	}
	pid := atoi(str(cols["pid"]))
	if pid <= 0 {
		return nil
	}
	e := telemetry.ProcessEvent{
		Source: Source, Device: h.device, DeviceID: h.deviceID,
		PID: pid, Image: str(cols["path"]), CommandLine: str(cols["cmdline"]),
		SHA256: str(cols["sha256"]), SHA1: str(cols["sha1"]),
	}
	// osquery's time is the time of the exec, in whole seconds.
	var when time.Time
	if s := str(cols["time"]); atoi(s) > 0 {
		if t, err := telemetry.ParseTime(s); err == nil {
			when = t
		}
	}
	e.Time = when
	if when.IsZero() {
		e.Time = h.logged // the query ran later than the exec: only a fallback
	}
	// The parent of an exec is the process that forked it. es_process_events
	// also records the original parent, which survives a reparenting to
	// launchd.
	e.PPID = atoi(str(cols["parent"]))
	if op := atoi(str(cols["original_parent"])); op > 0 {
		e.PPID = op
	}
	if e.PPID < 0 { // process_events: -1 when the parent cannot be determined
		e.PPID = 0
	}
	if uid := str(cols["uid"]); uid != "" {
		name := str(cols["username"])
		if name == "" {
			name = str(cols["user"])
		}
		e.Account = &telemetry.Account{ID: uid, Name: name}
	}
	e.Signature = signatureOf(cols)
	if !when.IsZero() {
		e.Start = rd.chainStart(chainKey{h.device, e.PID, e.PPID}, when)
	}
	return rd.emit(e)
}

// chainStart returns the start of the process the row belongs to: the time of
// the first row of its exec chain.
func (rd *reader) chainStart(k chainKey, t time.Time) time.Time {
	for _, s := range rd.chains[k] {
		if !t.Before(s.first.Add(-chainGap)) && !t.After(s.last.Add(chainGap)) {
			if t.Before(s.first) {
				s.first = t
			}
			if t.After(s.last) {
				s.last = t
			}
			return s.first
		}
	}
	rd.chains[k] = append(rd.chains[k], &span{first: t, last: t})
	return t
}

// signatureOf reads the code signature facts of an es_process_events row.
//
// The table has no "signature is valid" column. The only statement about
// validity is codesigning_flags, which lists NOT_VALID when the kernel's
// CS_VALID flag of the process is clear: the signature was invalid from the
// start, or became invalid when a page was loaded. CS_VALID is the kernel's
// verdict on the code directory, not an evaluation of the certificate chain,
// the notarization or revocation, and an ad hoc signature (flag ADHOC, no
// team id) has it too. So "valid" here means "the kernel did not flag the
// signature", and team_id is what a signature adds: an identity the kernel
// read from the signature. Without the codesigning_flags column nothing is
// said about validity and the signature is not recorded (nil), because a team
// id alone is not worth anything when the signature may be invalid.
//
// A process with NOT_VALID and no signing id, team id or code directory hash
// is reported unsigned; any other NOT_VALID process is invalid. The
// publisher is never set: the table has no certificate subject.
func signatureOf(cols map[string]any) *telemetry.Signature {
	flags, ok := cols["codesigning_flags"]
	if !ok {
		return nil
	}
	notValid := false
	for _, f := range strings.Split(str(flags), ",") {
		if strings.TrimSpace(f) == "NOT_VALID" {
			notValid = true
		}
	}
	team := str(cols["team_id"])
	if notValid {
		if str(cols["signing_id"]) == "" && team == "" && strings.Trim(str(cols["cdhash"]), "0") == "" {
			return &telemetry.Signature{Status: telemetry.SigUnsigned}
		}
		return &telemetry.Signature{Status: telemetry.SigInvalid, TeamID: team}
	}
	return &telemetry.Signature{Status: telemetry.SigValid, TeamID: team}
}

// str renders a JSON value the way osquery means it: values are strings, and
// numbers appear when the logger runs with numerics.
func str(v any) string {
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

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

var _ telemetry.Reader = Read
