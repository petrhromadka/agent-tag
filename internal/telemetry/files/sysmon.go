package files

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/telemetry/sysmon"
)

// SourceSysmon is the Source of the events ReadSysmon emits.
const SourceSysmon = "sysmon-file"

// ReadSysmon reads Sysmon event 11 (FileCreate) from an export in either form
// that internal/telemetry/sysmon reads (wevtutil XML, evtx_dump JSON). Other
// event ids are skipped, so the file of the process creations can be read
// again as it is. Every event 11 is a write: Sysmon logs a file that is
// created or overwritten. It does not log a file that is changed in place (an
// append, a write to an open file) and it logs no read at all, so Sysmon
// shows agent-config-written for a file that was created or replaced and
// nothing for secret-access.
//
// The fields read are UtcTime, ProcessGuid, ProcessId, Image, TargetFilename
// and User (System/Computer names the device). Sysmon writes "-" for an empty
// field.
//
// Sources (read 2026-12-06):
//   - https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon (Event
//     ID 11: FileCreate, "File create operations are logged when a file is
//     created or overwritten");
//   - https://logtriage.app/reference/sysmon-events/11/ (the fields of event 11,
//     schema 4.90; a third-party reference of the manifest).
//
// The fixtures are synthetic; the reader has not run against a live Sysmon
// outside the Windows runner of the CI job (e2e/sysmon_test.go).
func ReadSysmon(r io.Reader, emit func(Event) error) error {
	return sysmon.Each(r, func(n int, rec sysmon.Record) error {
		if rec.ID != "11" {
			return nil
		}
		if rec.Provider != "" && !strings.EqualFold(rec.Provider, sysmon.Provider) {
			return nil
		}
		d := rec.Data
		for k, v := range d {
			if v == "-" {
				d[k] = ""
			}
		}
		e := Event{Source: SourceSysmon, Op: OpWrite, Device: rec.Computer, Image: d["Image"], User: d["User"], Path: d["TargetFilename"], EntityID: guid(d["ProcessGuid"])}
		if e.Device == "" {
			return fmt.Errorf("record %d: no System/Computer", n)
		}
		if e.Path == "" {
			return fmt.Errorf("record %d: Sysmon event 11 without TargetFilename", n)
		}
		var err error
		if e.Time, err = parseTime(fmt.Sprintf("record %d: UtcTime", n), firstNonEmpty(d["UtcTime"], rec.Time)); err != nil {
			return err
		}
		if s := d["ProcessId"]; s != "" {
			if e.PID, err = strconv.Atoi(s); err != nil || e.PID < 0 {
				return fmt.Errorf("record %d: invalid ProcessId %q", n, s)
			}
		}
		if !e.ProcessKnown() {
			return fmt.Errorf("record %d: event 11 names no process (no ProcessId, no ProcessGuid)", n)
		}
		e.Normalize()
		return emit(e)
	})
}

func guid(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "{}"))
	if s == "" {
		return ""
	}
	return "{" + s + "}"
}
