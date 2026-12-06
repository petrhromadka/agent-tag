// Package sysmon reads Sysmon event 1 (process creation) exported from the
// Windows event log, for 'agent-tag reconcile --input sysmon:<file>'.
//
// Two export forms are read, and detected from the first character:
//
//   - XML as 'wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml' writes
//     it: a sequence of <Event> elements without a single root. An <Events>
//     root, the event namespace, single or double quotes, and a UTF-8 or
//     UTF-16 byte order mark are accepted (PowerShell's > redirection writes
//     UTF-16).
//   - JSON as 'evtx_dump -o jsonl' (github.com/omerbenamram/evtx) writes
//     it: one {"Event": {"System": {...}, "EventData": {...}}} object per
//     line. 'evtx_dump -o json' (pretty printed, with a "Record N" line
//     before each object), a JSON array of such objects, and objects
//     without the "Event" wrapper are accepted too, because they cost
//     nothing: the same decoder reads them. evtx_dump writes a value with
//     XML attributes as {"#attributes": {...}, "#text": ...} (or, with
//     --separate-json-attributes, as Name_attributes next to Name); both are
//     read, and numbers are accepted as strings or numbers.
//
// What Sysmon records, and what it does not:
//
//   - The account is the name in 'User' (DOMAIN\name), never the SID, so a
//     tag bound only to 'sid:' cannot be verified from Sysmon alone; a
//     'user:' binding can.
//   - Event 1 records no code signature; the signature is left unset.
//   - Hashes are the algorithms configured in HashAlgorithms ('SHA1=..,
//     MD5=..,SHA256=..,IMPHASH=..'); SHA-256 and SHA-1 are read.
//   - The parent is described inline (ParentProcessGuid, ParentProcessId,
//     ParentImage, ParentCommandLine, and ParentUser in recent Sysmon
//     versions) but without a start time; the adapter emits an event for it
//     with the child's time, joined by ProcessGuid.
//   - Sysmon writes "-" for an empty field; it is read as empty.
//
// Sources (read 2026-12-04):
//
//   - https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
//     (Event ID 1, HashAlgorithms; the page lists no field table).
//   - https://logtriage.app/reference/sysmon-events/1/ (field list of
//     event 1, schema 4.90; a third-party reference).
//   - https://github.com/omerbenamram/evtx README and tests/snapshots
//     (shape of the JSON that evtx_dump writes, version 0.12.2).
//
// The adapter is checked against synthetic fixtures written from these
// descriptions, not against a live Sysmon export.
package sysmon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Source is the Source of every event this adapter emits.
const Source = "sysmon"

const provider = "Microsoft-Windows-Sysmon"

// Read reads a Sysmon event 1 export, as XML or JSON, and emits one event
// per process creation, plus one for each parent the record describes.
func Read(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	return each(r, func(n int, rec record) error { return convert(n, rec, emit) })
}

// Record is one event of a Sysmon export, whatever form it came in: the
// numbers of its fields are in Data under Sysmon's own names (Image,
// ProcessGuid, QueryName, ...).
type Record struct {
	ID       string // System/EventID
	Provider string // System/Provider/@Name, "" when the export has none
	Computer string // System/Computer
	Time     string // System/TimeCreated/@SystemTime
	Data     map[string]string
}

// Each reads a Sysmon export in either form and calls fn for every event
// record, of any event id, with its number (from 1). internal/telemetry/network
// reads events 3 and 22 through it.
func Each(r io.Reader, fn func(n int, rec Record) error) error {
	return each(r, func(n int, rec record) error {
		return fn(n, Record{ID: rec.id, Provider: rec.provider, Computer: rec.computer, Time: rec.time, Data: rec.data})
	})
}

// Provider is the event log provider name of Sysmon, for readers of Record.
const Provider = provider

func each(r io.Reader, handle func(n int, rec record) error) error {
	br, err := open(r)
	if err != nil {
		return err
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
		case '<':
			_ = br.UnreadByte()
			return readXML(br, handle)
		case '{', '[', 'R':
			_ = br.UnreadByte()
			return readJSON(br, handle)
		}
		return errors.New("record 1: not a Sysmon export (expected XML from wevtutil or JSON from evtx_dump)")
	}
}

// open removes a byte order mark; UTF-16 input is converted to UTF-8.
func open(r io.Reader) (*bufio.Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	head, _ := br.Peek(3)
	switch {
	case bytes.HasPrefix(head, []byte{0xef, 0xbb, 0xbf}):
		_, _ = br.Discard(3)
	case bytes.HasPrefix(head, []byte{0xff, 0xfe}), bytes.HasPrefix(head, []byte{0xfe, 0xff}):
		raw, err := io.ReadAll(br)
		if err != nil {
			return nil, err
		}
		big := raw[0] == 0xfe
		raw = raw[2:]
		units := make([]uint16, 0, len(raw)/2)
		for i := 0; i+1 < len(raw); i += 2 {
			if big {
				units = append(units, uint16(raw[i])<<8|uint16(raw[i+1]))
			} else {
				units = append(units, uint16(raw[i+1])<<8|uint16(raw[i]))
			}
		}
		return bufio.NewReaderSize(strings.NewReader(string(utf16.Decode(units))), 64<<10), nil
	}
	return br, nil
}

// record is the part of an event this adapter reads, whatever the export
// form.
type record struct {
	id       string
	provider string
	computer string
	time     string // System/TimeCreated/@SystemTime
	data     map[string]string
}

// ---- XML

type xmlEvent struct {
	System struct {
		Provider struct {
			Name string `xml:"Name,attr"`
		} `xml:"Provider"`
		EventID     string `xml:"EventID"`
		TimeCreated struct {
			SystemTime string `xml:"SystemTime,attr"`
		} `xml:"TimeCreated"`
		Computer string `xml:"Computer"`
	} `xml:"System"`
	EventData struct {
		Data []struct {
			Name  string `xml:"Name,attr"`
			Value string `xml:",chardata"`
		} `xml:"Data"`
	} `xml:"EventData"`
}

func readXML(r io.Reader, handle func(n int, rec record) error) error {
	d := xml.NewDecoder(r)
	// The input is UTF-8 by now, whatever its declaration says.
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	n := 0
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("record %d: %w", n+1, err)
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		switch start.Name.Local {
		case "Events":
			continue
		case "Event":
		default:
			return fmt.Errorf("record %d: <%s> is not an event log record (expected <Event>)", n+1, start.Name.Local)
		}
		n++
		var ev xmlEvent
		if err := d.DecodeElement(&ev, &start); err != nil {
			return fmt.Errorf("record %d: %w", n, err)
		}
		rec := record{
			id:       strings.TrimSpace(ev.System.EventID),
			provider: strings.TrimSpace(ev.System.Provider.Name),
			computer: strings.TrimSpace(ev.System.Computer),
			time:     strings.TrimSpace(ev.System.TimeCreated.SystemTime),
			data:     map[string]string{},
		}
		for _, f := range ev.EventData.Data {
			if f.Name != "" {
				rec.data[f.Name] = strings.TrimSpace(f.Value)
			}
		}
		if err := handle(n, rec); err != nil {
			return err
		}
	}
}

// ---- JSON

func readJSON(r io.Reader, handle func(n int, rec record) error) error {
	dec := json.NewDecoder(&recordLines{br: bufio.NewReaderSize(r, 64<<10)})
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
			rec, err := jsonRecord(obj)
			if err != nil {
				return fmt.Errorf("record %d: %w", n, err)
			}
			if err := handle(n, rec); err != nil {
				return err
			}
		}
	}
}

// recordLines drops the "Record 12" lines that 'evtx_dump -o json' writes
// between objects. A line of JSON never starts with an R.
type recordLines struct {
	br  *bufio.Reader
	buf []byte
}

func (f *recordLines) Read(p []byte) (int, error) {
	for len(f.buf) == 0 {
		line, err := f.br.ReadBytes('\n')
		if len(line) > 0 && (line[0] != 'R' || !bytes.HasPrefix(line, []byte("Record "))) {
			f.buf = line
		}
		if err != nil && len(f.buf) == 0 {
			return 0, err
		}
	}
	n := copy(p, f.buf)
	f.buf = f.buf[n:]
	return n, nil
}

func jsonRecord(obj map[string]any) (record, error) {
	ev := obj
	if e, ok := obj["Event"].(map[string]any); ok {
		ev = e
	}
	sys, _ := ev["System"].(map[string]any)
	if sys == nil {
		return record{}, errors.New("not an event log record (no System element)")
	}
	rec := record{
		id:       text(sys["EventID"]),
		provider: attr(sys, "Provider", "Name"),
		computer: text(sys["Computer"]),
		time:     attr(sys, "TimeCreated", "SystemTime"),
		data:     map[string]string{},
	}
	data, _ := ev["EventData"].(map[string]any)
	for k, v := range data {
		rec.data[k] = text(v)
	}
	return rec, nil
}

// text returns the text of a JSON value as evtx_dump renders an XML element:
// a string, a number, or an object with the text in "#text".
func text(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case json.Number:
		return x.String()
	case bool:
		return strconv.FormatBool(x)
	case map[string]any:
		return text(x["#text"])
	}
	return ""
}

// attr returns an XML attribute of the child element key, in either of
// evtx_dump's renderings.
func attr(obj map[string]any, key, name string) string {
	if child, ok := obj[key].(map[string]any); ok {
		if a, ok := child["#attributes"].(map[string]any); ok {
			return text(a[name])
		}
	}
	if a, ok := obj[key+"_attributes"].(map[string]any); ok {
		return text(a[name])
	}
	return ""
}

// ---- conversion

// convert emits the events of one record.
func convert(n int, rec record, emit func(telemetry.ProcessEvent) error) error {
	if rec.id != "1" {
		return nil
	}
	d := rec.data
	for k, v := range d {
		if v == "-" {
			d[k] = ""
		}
	}
	if rec.provider != "" && !strings.EqualFold(rec.provider, provider) {
		return nil
	}
	if d["ProcessGuid"] == "" {
		if rec.provider == "" {
			return nil // some other provider's event 1
		}
		return fmt.Errorf("record %d: Sysmon event 1 without ProcessGuid", n)
	}
	device := rec.computer
	if device == "" {
		return fmt.Errorf("record %d: no System/Computer", n)
	}
	start, err := telemetry.ParseTime(d["UtcTime"])
	if err != nil {
		return fmt.Errorf("record %d: UtcTime: %w", n, err)
	}
	when := start
	if rec.time != "" {
		if when, err = telemetry.ParseTime(rec.time); err != nil {
			return fmt.Errorf("record %d: SystemTime: %w", n, err)
		}
	}
	pid, err := pidOf(d["ProcessId"])
	if err != nil {
		return fmt.Errorf("record %d: ProcessId: %w", n, err)
	}
	ppid, err := pidOf(d["ParentProcessId"])
	if err != nil {
		return fmt.Errorf("record %d: ParentProcessId: %w", n, err)
	}
	hashes := parseHashes(d["Hashes"])
	e := telemetry.ProcessEvent{
		Source: Source, Time: when, Device: device,
		PID: pid, Start: start, EntityID: guid(d["ProcessGuid"]),
		PPID: ppid, ParentEntityID: guid(d["ParentProcessGuid"]),
		Image: d["Image"], OriginalName: d["OriginalFileName"],
		SHA256: hashes["SHA256"], SHA1: hashes["SHA1"],
		CommandLine: d["CommandLine"],
		Account:     account(d["User"]),
	}
	e.Normalize()
	if err := emit(e); err != nil {
		return err
	}
	if ppid <= 0 && e.ParentEntityID == "" {
		return nil
	}
	// The parent, as far as this record says. Event 1 has no parent start
	// time; the process guid joins it to the parent's own record.
	p := telemetry.ProcessEvent{
		Source: Source, Time: when, Device: device,
		PID: ppid, EntityID: e.ParentEntityID,
		Image: d["ParentImage"], CommandLine: d["ParentCommandLine"],
		Account: account(d["ParentUser"]),
	}
	p.Normalize()
	return emit(p)
}

func pidOf(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("invalid process id %q", s)
	}
	return v, nil
}

// guid returns a Sysmon GUID in one form: lower case, in braces. Sysmon and
// the EVTX converters differ in case.
func guid(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "{}"))
	if s == "" {
		return ""
	}
	return "{" + s + "}"
}

// account maps Sysmon's User, DOMAIN\name. Sysmon records no SID.
func account(user string) *telemetry.Account {
	if user == "" {
		return nil
	}
	return &telemetry.Account{Name: user}
}

// parseHashes splits 'SHA1=..,MD5=..,SHA256=..,IMPHASH=..' by algorithm.
func parseHashes(s string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(part, "=")
		if ok {
			out[strings.ToUpper(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	return out
}
