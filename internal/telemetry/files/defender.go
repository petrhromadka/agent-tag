package files

import (
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/telemetry/hunting"
)

// SourceDefender is the Source of the events ReadDefender emits.
const SourceDefender = "defender-file"

var defenderFormat = hunting.Format{
	Name:     "defender-file",
	Table:    "a DeviceFileEvents (or DeviceEvents) export",
	Known:    []string{"devicename", "actiontype", "foldername", "folderpath", "filename", "initiatingprocessid", "initiatingprocessfilename"},
	Expected: "Timestamp, DeviceName, ActionType, FolderPath, FileName, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessFolderPath, InitiatingProcessFileName",
}

// ReadDefender reads a Microsoft Defender XDR advanced hunting export of
// DeviceFileEvents, and of the file reads that DeviceEvents holds, in the forms
// internal/telemetry/hunting reads (CSV with a header, the Graph or the
// Defender for Endpoint API response, a JSON array or one row per line). A
// query that unions both tables works too:
//
//	union DeviceFileEvents, DeviceEvents | where ActionType in ("FileCreated", "FileModified", "FileRenamed", "SensitiveFileRead")
//
// ActionType decides the operation: FileCreated, FileModified and FileRenamed
// are writes (for a rename, FolderPath and FileName are the new name),
// SensitiveFileRead is a read, every other action type is skipped. The process
// is the initiating process: InitiatingProcessId with
// InitiatingProcessCreationTime, which join the process tree by device, id and
// start time; its image is InitiatingProcessFolderPath joined with
// InitiatingProcessFileName. DeviceName is the device's FQDN and DeviceId its
// service id.
//
// What Defender records: DeviceFileEvents holds creations, modifications,
// renames and deletions, "not a dependable record of every file read". Whether
// SensitiveFileRead records a credential read is not established: Microsoft
// Learn does not name the action type, the in-portal schema reference
// describes it as "a file that matched DLP policy was accessed or processes
// that are reading sensitive files such as ssh keys, Outlook mail archives
// etc.", and the one tenant a practitioner checked (2026-10-28) showed
// security software reading Office files, with empty AdditionalFields. Run
//
//	DeviceEvents | where ActionType == "SensitiveFileRead" | summarize count() by InitiatingProcessFileName
//
// in your own tenant before relying on it.
//
// Sources (read 2026-12-06):
//   - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table
//     (the columns; the ActionType values are in the portal's schema reference);
//   - https://umbrasec.dev/research/detecting-hijacked-ai-coding-agents
//     (2026-10-26: SensitiveFileRead of DeviceEvents, the portal's description);
//   - https://kqlquery.com/posts/defender-endpoint-timeline-internals/
//     (2026-01-25: SensitiveFileRead is in DeviceEvents and available in
//     advanced hunting).
//
// The fixtures are synthetic; the reader has not run against a live tenant.
func ReadDefender(r io.Reader, emit func(Event) error) error {
	return hunting.Read(r, defenderFormat, func(n int, row hunting.Row) error {
		var op string
		switch action := row.Get("ActionType"); action {
		case "FileCreated", "FileModified", "FileRenamed":
			op = OpWrite
		case "SensitiveFileRead":
			op = OpRead
		default:
			return nil
		}
		e := Event{
			Source: SourceDefender, Op: op, Device: row.Get("DeviceName"), DeviceID: row.Get("DeviceId"),
			Image: joinPath(row.Get("InitiatingProcessFolderPath"), row.Get("InitiatingProcessFileName")),
			User:  defenderUser(row),
			Path:  joinPath(row.Get("FolderPath"), row.Get("FileName")),
		}
		if e.Device == "" {
			return fmt.Errorf("defender-file record %d: no DeviceName", n)
		}
		if e.Path == "" {
			return fmt.Errorf("defender-file record %d: no FolderPath and FileName", n)
		}
		var err error
		if e.Time, err = parseTime(fmt.Sprintf("defender-file record %d: Timestamp", n), row.Get("Timestamp")); err != nil {
			return err
		}
		if s := row.Get("InitiatingProcessId"); s != "" {
			if e.PID, err = strconv.Atoi(s); err != nil || e.PID < 0 {
				return fmt.Errorf("defender-file record %d: invalid InitiatingProcessId %q", n, s)
			}
		}
		if s := row.Get("InitiatingProcessCreationTime"); s != "" {
			if e.Start, err = parseTime(fmt.Sprintf("defender-file record %d: InitiatingProcessCreationTime", n), s); err != nil {
				return err
			}
		}
		if !e.ProcessKnown() {
			return fmt.Errorf("defender-file record %d: names no process (no InitiatingProcessId)", n)
		}
		e.Normalize()
		return emit(e)
	})
}

func defenderUser(row hunting.Row) string {
	name := row.Get("InitiatingProcessAccountName")
	if d := row.Get("InitiatingProcessAccountDomain"); d != "" && name != "" {
		return d + `\` + name
	}
	return name
}

// joinPath joins a folder and a file name with the separator the folder uses.
func joinPath(folder, name string) string {
	if folder == "" || name == "" {
		return firstNonEmpty(folder, name)
	}
	if strings.HasSuffix(strings.ToLower(folder), strings.ToLower(name)) {
		return folder
	}
	sep := "/"
	if strings.Contains(folder, `\`) {
		sep = `\`
	}
	return strings.TrimRight(folder, `/\`) + sep + name
}
