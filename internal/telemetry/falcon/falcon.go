// Package falcon reads CrowdStrike Falcon ProcessRollup2 and
// SyntheticProcessRollup2 events exported from Event Search or from Falcon
// LogScale / Next-Gen SIEM, for 'agent-tag reconcile --input falcon:<file>'.
//
// Three export forms are read, and detected from the first character: CSV
// with a header row, a JSON array of objects, and NDJSON (one object per
// line; concatenated or pretty-printed objects work too). Values may be JSON
// strings or numbers; Falcon writes all of them as strings. A UTF-8 byte
// order mark and CRLF line ends are accepted. The export query that selects
// the fields below is rules/crowdstrike/reconcile-export.txt.
//
// Fields read, and what they become:
//
//	event_simpleName (or #event_simpleName)  ProcessRollup2 or SyntheticProcessRollup2; every other event is skipped
//	aid                       DeviceID
//	ComputerName              Device (Falcon's short name, e.g. BUILD-1)
//	TargetProcessId           EntityID (Falcon's unique process id)
//	ParentProcessId           ParentEntityID (the parent's TargetProcessId)
//	RawProcessId              PID (the operating system's pid)
//	ProcessStartTime          Start (epoch seconds, fractional)
//	timestamp (or @timestamp, _time) Time (epoch milliseconds, or ISO 8601)
//	ImageFileName             Image, kept as Falcon writes it (\Device\HarddiskVolume3\...)
//	CommandLine, SHA256HashData, SHA1HashData
//	UserSid, UserName         Account ID and Name (UID stands in for UserSid on Linux and macOS)
//	ParentBaseFileName        an event for the parent with its entity id and file name
//
// What Falcon does not record, and what follows:
//
//   - ProcessRollup2 carries no ComputerName on Falcon Data Replicator
//     files; Event Search and LogScale add it. A record without it is an
//     error that names the record: add ComputerName to the export.
//   - The parent is known by its Falcon id and file name only: no OS pid, no
//     start time, no command line, no path. The parent's own record, when it
//     is in the export, supplies those through the shared id. A parent whose
//     record is not in the export has a name but no hash.
//   - GrandParentBaseFileName is a name without an id and cannot be joined
//     to anything, so it is not read.
//   - UserName is the bare account name, without its domain, so a tag bound
//     only to 'user:DOMAIN\name' cannot be verified from Falcon; 'sid:' and
//     'uid:' bindings can.
//   - Falcon records no code signature in ProcessRollup2 (SignInfoFlags is a
//     bit field, not a publisher): the signature is left unset.
//   - ImageFileName is a kernel device path, so the drive letter is unknown;
//     the adapter does not guess it.
//
// Sources (read 2026-12-04; CrowdStrike's own event dictionary is behind the
// Falcon console login, so the field list comes from public descriptions):
//
//   - https://logtriage.app/reference/crowdstrike-events/processrollup2/ and
//     .../syntheticprocessrollup2/ (field lists assembled from Panther's FDR
//     schema, Splunk's data source and CrowdStrike's logscale-community-content).
//   - https://github.com/CrowdStrike/logscale-community-content (queries that
//     read ComputerName, UserName, TargetProcessId and ParentProcessId from
//     ProcessRollup2 in LogScale).
//
// The adapter is checked against synthetic fixtures written from these
// descriptions, not against a live Falcon export.
package falcon

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Source is the Source of every event this adapter emits.
const Source = "falcon"

// Read reads a Falcon process export (CSV, JSON array or NDJSON) and emits
// one event per process record, plus one for each parent the record names.
func Read(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	br := bufio.NewReaderSize(r, 64<<10)
	if head, _ := br.Peek(3); bytes.HasPrefix(head, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	}
	for {
		c, err := br.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		case '{', '[':
			_ = br.UnreadByte()
			return readJSON(br, emit)
		}
		_ = br.UnreadByte()
		return readCSV(br, emit)
	}
}

func readCSV(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.ReuseRecord = false
	header, err := cr.Read()
	if err != nil {
		return fmt.Errorf("record 1: no CSV header: %w", err)
	}
	for i := range header {
		header[i] = strings.TrimSpace(header[i])
	}
	known := map[string]string{}
	for _, h := range header {
		known[h] = ""
	}
	if !hasKey(known) {
		return errors.New("record 1: not a Falcon export (the CSV header has no event_simpleName, aid or TargetProcessId)")
	}
	n := 0
	for {
		row, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		n++
		if err != nil {
			return fmt.Errorf("record %d: %w", n, err)
		}
		rec := make(map[string]string, len(header))
		for i, h := range header {
			if i < len(row) && h != "" {
				rec[h] = strings.TrimSpace(row[i])
			}
		}
		if err := convert(n, rec, emit); err != nil {
			return err
		}
	}
}

// hasKey reports whether a record has a field only a Falcon event has.
func hasKey(rec map[string]string) bool {
	for _, k := range []string{"event_simpleName", "#event_simpleName", "aid", "TargetProcessId"} {
		if _, ok := rec[k]; ok {
			return true
		}
	}
	return false
}

func readJSON(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	dec := json.NewDecoder(r)
	dec.UseNumber()
	n := 0
	for {
		var v any
		err := dec.Decode(&v)
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("record %d: %w", n+1, err)
		}
		items := []any{v}
		if arr, ok := v.([]any); ok {
			items = arr
		}
		for _, it := range items {
			n++
			obj, ok := it.(map[string]any)
			if !ok {
				return fmt.Errorf("record %d: not a JSON object", n)
			}
			rec := make(map[string]string, len(obj))
			for k, val := range obj {
				switch x := val.(type) {
				case string:
					rec[k] = strings.TrimSpace(x)
				case json.Number:
					rec[k] = x.String()
				case bool:
					rec[k] = strconv.FormatBool(x)
				default:
					rec[k] = "" // null, arrays and objects carry nothing this adapter reads
				}
			}
			if !hasKey(rec) {
				return fmt.Errorf("record %d: not a Falcon event (no event_simpleName, aid or TargetProcessId)", n)
			}
			if err := convert(n, rec, emit); err != nil {
				return err
			}
		}
	}
}

// first returns the first non-empty of the fields.
func first(rec map[string]string, names ...string) string {
	for _, k := range names {
		if v := rec[k]; v != "" {
			return v
		}
	}
	return ""
}

// convert emits the events of one record.
func convert(n int, rec map[string]string, emit func(telemetry.ProcessEvent) error) error {
	if name := first(rec, "event_simpleName", "#event_simpleName"); name != "" {
		if name != "ProcessRollup2" && name != "SyntheticProcessRollup2" {
			return nil
		}
	} else if rec["TargetProcessId"] == "" || rec["ImageFileName"] == "" {
		// No event name in the export: a process record only if it looks
		// like one.
		return nil
	}
	id := rec["TargetProcessId"]
	if id == "" {
		return fmt.Errorf("record %d: no TargetProcessId", n)
	}
	device := rec["ComputerName"]
	if device == "" {
		return fmt.Errorf("record %d: no ComputerName (Falcon Data Replicator files lack it; add it to the export, see rules/crowdstrike/reconcile-export.txt)", n)
	}
	var (
		start, when time.Time
		err         error
	)
	if v := epoch(rec["ProcessStartTime"]); v != "" {
		if start, err = telemetry.ParseTime(v); err != nil {
			return fmt.Errorf("record %d: ProcessStartTime: %w", n, err)
		}
	}
	if v := epoch(first(rec, "timestamp", "@timestamp", "_time", "ContextTimeStamp")); v != "" {
		if when, err = telemetry.ParseTime(v); err != nil {
			return fmt.Errorf("record %d: timestamp: %w", n, err)
		}
	} else {
		when = start
	}
	pid := 0
	if v := rec["RawProcessId"]; v != "" {
		if pid, err = strconv.Atoi(strings.TrimSuffix(v, ".0")); err != nil || pid < 0 {
			return fmt.Errorf("record %d: invalid RawProcessId %q", n, v)
		}
	}
	e := telemetry.ProcessEvent{
		Source: Source, Time: when, Device: device, DeviceID: rec["aid"],
		PID: pid, Start: start, EntityID: id, ParentEntityID: zeroID(rec["ParentProcessId"]),
		Image: rec["ImageFileName"], SHA256: rec["SHA256HashData"], SHA1: rec["SHA1HashData"],
		CommandLine: rec["CommandLine"],
	}
	acc := telemetry.Account{ID: first(rec, "UserSid", "UID"), Name: rec["UserName"]}
	if acc != (telemetry.Account{}) {
		e.Account = &acc
	}
	e.Normalize()
	if err := emit(e); err != nil {
		return err
	}
	if e.ParentEntityID == "" || rec["ParentBaseFileName"] == "" {
		return nil
	}
	p := telemetry.ProcessEvent{
		Source: Source, Time: when, Device: device, DeviceID: rec["aid"],
		EntityID: e.ParentEntityID, Name: rec["ParentBaseFileName"],
	}
	p.Normalize()
	return emit(p)
}

// zeroID turns Falcon's "0" (no parent) into no id.
func zeroID(s string) string {
	if s == "0" {
		return ""
	}
	return s
}

// epoch rewrites a number in exponent notation (1.76458326025E9, which some
// exporters write) as plain digits; other text is returned as it is.
func epoch(s string) string {
	if strings.ContainsAny(s, "eE") {
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			return strconv.FormatFloat(f, 'f', 3, 64)
		}
	}
	return s
}
