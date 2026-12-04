// Package defender reads Microsoft Defender XDR advanced hunting exports of
// the DeviceProcessEvents table as normalized process events ("defender"
// input format of 'agent-tag reconcile').
//
// Forms read (the first byte of the input tells JSON from CSV; a UTF-8 byte
// order mark and CRLF line ends are accepted):
//
//   - CSV with a header row of column names, as saved from the results of
//     the advanced hunting page (the portal's Export produces an Excel
//     workbook, so save it as CSV, or export through the API and a script);
//   - the Microsoft Graph security/runHuntingQuery response
//     {"schema": [...], "results": [...]};
//   - the older Defender for Endpoint API response
//     {"Schema": [...], "Results": [...]};
//   - a plain JSON array of row objects, or one row object per line.
//
// Column names are matched case-insensitively. Every ProcessCreated record
// yields an event for the created process, and, as far as the record says
// anything about them, one for its initiating process (the parent) and one
// for the parent of the initiating process (the grandparent), so the process
// tree is complete when the parent's own record is not in the export.
// Records with another ActionType are skipped.
//
// What DeviceProcessEvents records, and what it does not (read 2026-12-04):
//
//   - FolderPath and InitiatingProcessFolderPath are documented as "folder
//     containing the file", but exports carry the full image path including
//     the file name. The reader accepts both: it appends the file name when
//     the path does not already end with it.
//   - SHA256 and InitiatingProcessSHA256 are "usually not populated"; use
//     SHA1. The reader fills whichever of the two is present, and the
//     reconciler matches SHA-1 through its hash aliases.
//   - There is no signature column for the created process. The initiating
//     process has InitiatingProcessSignatureStatus and
//     InitiatingProcessSignerType, whose values the documentation does not
//     list (practitioners show Valid, Unsigned and Unknown). The reader maps
//     Valid to valid, Unsigned to unsigned, Unknown and empty to "not
//     recorded", and any other value (Invalid, Expired, Revoked, ...) to
//     invalid. SignerType is not read.
//   - The query rules/kql/reconcile-export.kql joins DeviceFileCertificateInfo
//     on SHA1 and adds ProcessSigned, ProcessSignatureTrusted, ProcessSigner
//     and the same three with the prefix InitiatingProcess. When present they
//     take precedence: signed and trusted is valid, signed but not trusted is
//     invalid, not signed is unsigned, and the signer is the publisher. When
//     the join found nothing (the columns are empty) the signature is not
//     recorded.
//   - Only the parent of the initiating process is described, and only by
//     id, file name and start time; that is all the grandparent event holds.
//   - DeviceName is the device's FQDN as Defender knows it, DeviceId its
//     service id. ProcessUniqueId (the process start key) is not used: the
//     process id with the creation time identifies a process well enough.
//   - Times are UTC. The documentation does not show how the portal writes
//     datetime columns to a file; the reader accepts ISO 8601 with up to 9
//     fractional digits, which is what the APIs return.
//
// Sources followed (all read on 2026-12-04):
//
//   - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table
//   - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table
//   - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-overview (limits, UTC)
//   - https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-query-results (Export)
//   - https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery
//   - https://learn.microsoft.com/en-us/defender-endpoint/api/run-advanced-query-api
//
// The fixtures in testdata are synthetic; the reader has not been tested
// against a live tenant.
package defender

import (
	"bufio"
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

// Source is the value of ProcessEvent.Source this package sets.
const Source = "defender"

// row is one record: lower-cased column name to text.
type row map[string]string

func (r row) get(col string) string { return strings.TrimSpace(r[strings.ToLower(col)]) }

func (r row) has(col string) bool { _, ok := r[strings.ToLower(col)]; return ok }

// Read reads one export and calls emit for every process event in it.
func Read(rd io.Reader, emit func(telemetry.ProcessEvent) error) error {
	br := bufio.NewReaderSize(rd, 64<<10)
	if b, err := br.Peek(3); err == nil && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf {
		_, _ = br.Discard(3)
	}
	var first byte
	for {
		c, err := br.ReadByte()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("defender: %w", err)
		}
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
			first = c
			_ = br.UnreadByte()
			break
		}
	}
	n := 0
	handle := func(r row) error {
		n++
		return record(n, r, emit)
	}
	if first == '[' || first == '{' {
		return readJSON(br, handle, &n)
	}
	return readCSV(br, handle, &n)
}

// knownColumns identify a DeviceProcessEvents export.
var knownColumns = []string{"devicename", "processid", "actiontype", "initiatingprocessid", "processcreationtime", "initiatingprocessfilename"}

func readCSV(rd io.Reader, handle func(row) error, n *int) error {
	cr := csv.NewReader(rd)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	head, err := cr.Read()
	if err != nil {
		return fmt.Errorf("defender: CSV header: %w", err)
	}
	for i := range head {
		head[i] = strings.ToLower(strings.TrimSpace(head[i]))
	}
	known := false
	for _, h := range head {
		for _, k := range knownColumns {
			known = known || h == k
		}
	}
	if !known {
		return errors.New("defender: not a DeviceProcessEvents export: the first line is not a header of column names (expected DeviceName, ProcessId, ActionType, ...)")
	}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("defender: CSV record %d: %w", *n+1, err)
		}
		r := make(row, len(head))
		for i, h := range head {
			if i < len(rec) {
				r[h] = rec[i]
			} else {
				r[h] = ""
			}
		}
		if err := handle(r); err != nil {
			return err
		}
	}
}

// readJSON reads a stream of JSON values: an array of rows, a response
// object with "results" (any case), or row objects one after the other.
func readJSON(rd io.Reader, handle func(row) error, n *int) error {
	dec := json.NewDecoder(rd)
	dec.UseNumber()
	bad := func(err error) error { return fmt.Errorf("defender: JSON near record %d: %w", *n+1, err) }
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return bad(err)
		}
		switch tok {
		case json.Delim('['):
			if err := rowsOfArray(dec, handle, bad); err != nil {
				return err
			}
		case json.Delim('{'):
			single, wrapper := row{}, false
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return bad(err)
				}
				key, _ := kt.(string)
				if strings.EqualFold(key, "results") {
					wrapper = true
					t, err := dec.Token()
					if err != nil {
						return bad(err)
					}
					if t == nil {
						continue
					}
					if t != json.Delim('[') {
						return fmt.Errorf("defender: JSON: %q is not an array of rows", key)
					}
					if err := rowsOfArray(dec, handle, bad); err != nil {
						return err
					}
					continue
				}
				var v any
				if err := dec.Decode(&v); err != nil {
					return bad(err)
				}
				wrapper = wrapper || strings.EqualFold(key, "schema") || strings.HasPrefix(key, "@")
				single[strings.ToLower(key)] = text(v)
			}
			if _, err := dec.Token(); err != nil { // the closing brace
				return bad(err)
			}
			if len(single) > 0 && !wrapper {
				if err := handle(single); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("defender: JSON: unexpected %v where a row, an array of rows or a response object should start", tok)
		}
	}
	return nil
}

func rowsOfArray(dec *json.Decoder, handle func(row) error, bad func(error) error) error {
	for dec.More() {
		var obj map[string]any
		if err := dec.Decode(&obj); err != nil {
			return bad(err)
		}
		r := make(row, len(obj))
		for k, v := range obj {
			r[strings.ToLower(k)] = text(v)
		}
		if err := handle(r); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // the closing bracket
		return bad(err)
	}
	return nil
}

func text(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// record turns the n-th record into events.
func record(n int, r row, emit func(telemetry.ProcessEvent) error) error {
	if a := r.get("ActionType"); a != "" && !strings.EqualFold(a, "ProcessCreated") {
		return nil
	}
	for _, c := range []string{"DeviceName", "ProcessId", "ProcessCreationTime"} {
		if !r.has(c) {
			return fmt.Errorf("defender: record %d: no %s column; this is not a DeviceProcessEvents export, or the query dropped it (see rules/kql/reconcile-export.kql)", n, c)
		}
	}
	at, err := when(n, r, "Timestamp")
	if err != nil {
		return err
	}
	start, err := when(n, r, "ProcessCreationTime")
	if err != nil {
		return err
	}
	pid, err := num(n, r, "ProcessId")
	if err != nil {
		return err
	}
	ipid, err := num(n, r, "InitiatingProcessId")
	if err != nil {
		return err
	}
	istart, err := when(n, r, "InitiatingProcessCreationTime")
	if err != nil {
		return err
	}
	gpid, err := num(n, r, "InitiatingProcessParentId")
	if err != nil {
		return err
	}
	gstart, err := when(n, r, "InitiatingProcessParentCreationTime")
	if err != nil {
		return err
	}
	device, deviceID := r.get("DeviceName"), r.get("DeviceId")

	if gpid > 0 && !gstart.IsZero() {
		gp := telemetry.ProcessEvent{
			Source: Source, Time: at, Device: device, DeviceID: deviceID,
			PID: gpid, Start: gstart, Name: r.get("InitiatingProcessParentFileName"),
		}
		if err := emit(gp); err != nil {
			return err
		}
	}
	if ipid > 0 && !istart.IsZero() {
		parent := telemetry.ProcessEvent{
			Source: Source, Time: at, Device: device, DeviceID: deviceID,
			PID: ipid, Start: istart, PPID: gpid, ParentStart: gstart,
			Image:        imagePath(r.get("InitiatingProcessFolderPath"), r.get("InitiatingProcessFileName")),
			Name:         r.get("InitiatingProcessFileName"),
			OriginalName: r.get("InitiatingProcessVersionInfoOriginalFileName"),
			SHA256:       r.get("InitiatingProcessSHA256"),
			SHA1:         r.get("InitiatingProcessSHA1"),
			Signature:    signature(r, "InitiatingProcess"),
			CommandLine:  strings.TrimSpace(r["initiatingprocesscommandline"]),
			Account:      account(r.get("InitiatingProcessAccountDomain"), r.get("InitiatingProcessAccountName"), r.get("InitiatingProcessAccountSid"), r.get("InitiatingProcessAccountUpn")),
		}
		if err := emit(parent); err != nil {
			return err
		}
	}
	child := telemetry.ProcessEvent{
		Source: Source, Time: at, Device: device, DeviceID: deviceID,
		PID: pid, Start: start, PPID: ipid, ParentStart: istart,
		Image:        imagePath(r.get("FolderPath"), r.get("FileName")),
		Name:         r.get("FileName"),
		OriginalName: r.get("ProcessVersionInfoOriginalFileName"),
		SHA256:       r.get("SHA256"),
		SHA1:         r.get("SHA1"),
		Signature:    signature(r, "Process"),
		CommandLine:  strings.TrimSpace(r["processcommandline"]),
		Account:      account(r.get("AccountDomain"), r.get("AccountName"), r.get("AccountSid"), r.get("AccountUpn")),
	}
	return emit(child)
}

func when(n int, r row, col string) (time.Time, error) {
	v := r.get(col)
	if v == "" || strings.EqualFold(v, "null") {
		return time.Time{}, nil
	}
	t, err := telemetry.ParseTime(v)
	if err != nil {
		return time.Time{}, fmt.Errorf("defender: record %d: column %s: %w", n, col, err)
	}
	return t, nil
}

func num(n int, r row, col string) (int, error) {
	v := r.get(col)
	if v == "" || strings.EqualFold(v, "null") {
		return 0, nil
	}
	i, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		f, ferr := strconv.ParseFloat(v, 64)
		if ferr != nil || f != float64(int64(f)) {
			return 0, fmt.Errorf("defender: record %d: column %s: %q is not a process id", n, col, v)
		}
		i = int64(f)
	}
	return int(i), nil
}

// imagePath returns the full path of an image from FolderPath and FileName.
// Exports hold the full path in FolderPath; the documentation says the
// folder, so the file name is appended when the path does not end with it.
func imagePath(folder, name string) string {
	switch {
	case folder == "":
		return ""
	case name == "" || strings.EqualFold(telemetry.BaseName(folder), name):
		return folder
	case strings.HasSuffix(folder, `\`) || strings.HasSuffix(folder, "/"):
		return folder + name
	case strings.Contains(folder, `\`) || strings.Contains(folder, `:`):
		return folder + `\` + name
	}
	return folder + "/" + name
}

func account(domain, name, sid, upn string) *telemetry.Account {
	a := telemetry.Account{ID: sid, UPN: upn}
	switch {
	case name != "" && domain != "":
		a.Name = domain + `\` + name
	default:
		a.Name = name
	}
	if a == (telemetry.Account{}) {
		return nil
	}
	return &a
}

// signature reads the signature of the process whose columns start with
// prefix ("Process" or "InitiatingProcess"): the joined certificate columns
// of reconcile-export.kql first, then, for the initiating process, the
// InitiatingProcessSignatureStatus column of the table.
func signature(r row, prefix string) *telemetry.Signature {
	signed, okSigned := flag(r.get(prefix + "Signed"))
	trusted, okTrusted := flag(r.get(prefix + "SignatureTrusted"))
	if okSigned {
		switch {
		case !signed:
			return &telemetry.Signature{Status: telemetry.SigUnsigned}
		case okTrusted && trusted:
			return &telemetry.Signature{Status: telemetry.SigValid, Publisher: r.get(prefix + "Signer")}
		case okTrusted:
			return &telemetry.Signature{Status: telemetry.SigInvalid, Publisher: r.get(prefix + "Signer")}
		}
	}
	if prefix != "InitiatingProcess" {
		return nil
	}
	switch s := strings.ToLower(r.get("InitiatingProcessSignatureStatus")); s {
	case "", "unknown":
		return nil
	case "valid":
		return &telemetry.Signature{Status: telemetry.SigValid, Publisher: r.get(prefix + "Signer")}
	case "unsigned":
		return &telemetry.Signature{Status: telemetry.SigUnsigned}
	}
	return &telemetry.Signature{Status: telemetry.SigInvalid, Publisher: r.get(prefix + "Signer")}
}

// flag reads a boolean column; ok is false for an empty or unknown value.
func flag(s string) (v, ok bool) {
	switch strings.ToLower(s) {
	case "true", "1":
		return true, true
	case "false", "0":
		return false, true
	}
	return false, false
}
