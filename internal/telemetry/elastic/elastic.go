// Package elastic reads process start events in the Elastic Common Schema
// (ECS), as exported from Elasticsearch. Elastic Defend (Endpoint), Winlogbeat
// with the Sysmon module, Auditbeat and others write the same fields.
//
// The export forms read, which may be mixed in one input:
//
//   - documents, one JSON object per line or pretty-printed one after the
//     other, with nested objects ({"process":{"pid":1}}), flattened dotted
//     keys ({"process.pid":1}) or both;
//   - search hits ({"_index":"...","_source":{...}}), as elasticdump and
//     Logstash write them;
//   - a whole _search (or _msearch) response ({"hits":{"hits":[...]}});
//   - a JSON array of any of these.
//
// A record is a process creation when event.category contains "process" and
// event.type contains "start": this is how Elastic Defend writes the Windows
// event.action "start", the Linux and macOS "exec" and "fork", how Sysmon
// event 1 and Auditbeat's executed events are mapped. Records of other
// categories, the "end" of a process and every other record are skipped.
//
// What is read: @timestamp, host.name (else host.hostname) and host.id,
// process.pid, entity_id, start, executable, name, command_line (else args),
// hash.sha256 and hash.sha1, pe.original_file_name, code_signature.*,
// user.id, name and domain (else process.user.*), and for the parent
// process.parent.pid, entity_id, start, executable, name, command_line (else
// args), hash.* and code_signature.*, from which a second event is emitted
// for the parent. Where process.start is missing (Elastic Defend on Windows,
// Sysmon through Winlogbeat) the creation time is the @timestamp of the
// start event.
//
// Code signatures: ECS leaves code_signature.valid and trusted unpopulated
// when the product did not check them. Elastic Defend writes exists, trusted,
// subject_name and status, not valid. A signature is reported valid when the
// product says it is trusted (or valid, and not untrusted), invalid when it
// says it is not, and unsigned when exists is false. A signature that exists
// without a verdict is not recorded (nil): a name alone proves nothing.
//
// Sources, read on 2026-12-04:
//   - ECS field reference, process, code_signature, user, pe, hash:
//     https://github.com/elastic/ecs/blob/main/docs/reference/ecs-process.md
//     https://github.com/elastic/ecs/blob/main/docs/reference/ecs-code_signature.md
//     https://github.com/elastic/ecs/blob/main/docs/reference/ecs-user.md
//     https://github.com/elastic/ecs/blob/main/docs/reference/ecs-pe.md
//     https://github.com/elastic/ecs/blob/main/docs/reference/ecs-allowed-values-event-type.md
//   - Elastic Defend (endpoint-package) process events, their event.action
//     values and fields on Linux, macOS and Windows:
//     https://github.com/elastic/endpoint-package/tree/main/custom_documentation/doc/endpoint/process
//     https://github.com/elastic/endpoint-package/blob/main/package/endpoint/data_stream/process/sample_event.json
package elastic

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Source is the Source of the events this package emits.
const Source = "elastic"

// Read reads an Elastic export and emits an event for every process start,
// and one for its parent when the record describes it.
func Read(r io.Reader, emit func(telemetry.ProcessEvent) error) error {
	br := bufio.NewReaderSize(r, 1<<20)
	if b, _ := br.Peek(3); bytes.Equal(b, []byte{0xef, 0xbb, 0xbf}) {
		_, _ = br.Discard(3)
	}
	dec := json.NewDecoder(br)
	dec.UseNumber()
	rd := &reader{emit: emit}
	for n := 1; ; n++ {
		var v any
		err := dec.Decode(&v)
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("record %d: %w", n, err)
		}
		if err := rd.value(n, v); err != nil {
			return err
		}
	}
	if rd.docs > 0 && !rd.ecs {
		return fmt.Errorf("not Elastic ECS output: none of the %d documents has an ECS field (@timestamp, event, host or process)", rd.docs)
	}
	return nil
}

type reader struct {
	emit func(telemetry.ProcessEvent) error
	docs int  // documents seen
	ecs  bool // one of them looks like ECS
}

// value handles one top-level JSON value: a document, a hit, a response or an
// array of them. n is the number of the top-level value, for errors.
func (rd *reader) value(n int, v any) error {
	switch v := v.(type) {
	case []any:
		for _, e := range v {
			if err := rd.value(n, e); err != nil {
				return err
			}
		}
		return nil
	case map[string]any:
		if rs, ok := v["responses"].([]any); ok { // _msearch
			return rd.value(n, rs)
		}
		if h, ok := v["hits"].(map[string]any); ok { // _search
			if list, ok := h["hits"].([]any); ok {
				return rd.value(n, list)
			}
		}
		if src, ok := v["_source"].(map[string]any); ok { // a hit
			return rd.doc(n, src)
		}
		return rd.doc(n, v)
	}
	return fmt.Errorf("record %d: not a JSON object or array", n)
}

// flatten turns nested objects and dotted keys into one map of dotted keys.
// Arrays stay values.
func flatten(prefix string, m map[string]any, out map[string]any) {
	for k, v := range m {
		key := prefix + k
		if sub, ok := v.(map[string]any); ok {
			flatten(key+".", sub, out)
			continue
		}
		out[key] = v
	}
}

type doc map[string]any

// str returns the string of a field; an array (as the fields API writes
// every value) yields its first element.
func (d doc) str(key string) string {
	return scalar(d[key])
}

func scalar(v any) string {
	switch v := v.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	case []any:
		if len(v) > 0 {
			return scalar(v[0])
		}
	}
	return ""
}

func (d doc) int(key string) int {
	n, err := strconv.Atoi(d.str(key))
	if err != nil {
		return 0
	}
	return n
}

// flag returns a boolean field and whether it is present.
func (d doc) flag(key string) (val, ok bool) {
	s := d.str(key)
	if s == "" {
		return false, false
	}
	b, err := strconv.ParseBool(s)
	return b, err == nil
}

// list returns the elements of an array field, or the single value.
func (d doc) list(key string) []string {
	switch v := d[key].(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			out = append(out, scalar(e))
		}
		return out
	case nil:
		return nil
	}
	if s := d.str(key); s != "" {
		return []string{s}
	}
	return nil
}

func (d doc) has(key string) bool {
	_, ok := d[key]
	return ok
}

func (rd *reader) doc(n int, src map[string]any) error {
	d := doc{}
	flatten("", src, d)
	rd.docs++
	for _, k := range []string{"@timestamp", "event.category", "event.type", "host.name", "process.pid"} {
		if d.has(k) {
			rd.ecs = true
		}
	}
	if !contains(d.list("event.category"), "process") || !contains(d.list("event.type"), "start") {
		return nil
	}
	when, _ := telemetry.ParseTime(d.str("@timestamp"))
	e := telemetry.ProcessEvent{
		Source: Source, Time: when,
		Device:   firstOf(d.str("host.name"), d.str("host.hostname")),
		DeviceID: d.str("host.id"),
		PID:      d.int("process.pid"),
		EntityID: d.str("process.entity_id"),
		PPID:     d.int("process.parent.pid"),

		ParentEntityID: d.str("process.parent.entity_id"),
	}
	if e.PPID == 0 {
		e.PPID = d.int("process.ppid") // ECS before 1.x called it so
	}
	e.Start = parse(d.str("process.start"))
	if e.Start.IsZero() {
		e.Start = when // the start event is stamped when the process starts
	}
	e.ParentStart = parse(d.str("process.parent.start"))
	fill(&e, d, "process.")
	e.Account = account(d)
	if err := rd.emit(e); err != nil {
		return err
	}
	// The parent, as far as the record describes it.
	p := telemetry.ProcessEvent{
		Source: Source, Time: when, Device: e.Device, DeviceID: e.DeviceID,
		PID: e.PPID, Start: e.ParentStart, EntityID: e.ParentEntityID,
	}
	fill(&p, d, "process.parent.")
	if p.PID > 0 && (!p.Start.IsZero() || p.EntityID != "") {
		if id := d.str("process.parent.user.id"); id != "" {
			p.Account = &telemetry.Account{ID: id, Name: d.str("process.parent.user.name")}
		}
		return rd.emit(p)
	}
	return nil
}

// fill sets the image facts of a process, read under prefix
// ("process." or "process.parent.").
func fill(e *telemetry.ProcessEvent, d doc, prefix string) {
	e.Image = d.str(prefix + "executable")
	e.Name = d.str(prefix + "name")
	e.OriginalName = d.str(prefix + "pe.original_file_name")
	e.SHA256 = d.str(prefix + "hash.sha256")
	e.SHA1 = d.str(prefix + "hash.sha1")
	e.CommandLine = d.str(prefix + "command_line")
	if e.CommandLine == "" {
		e.CommandLine = strings.Join(d.list(prefix+"args"), " ")
	}
	e.Signature = signature(d, prefix+"code_signature.")
}

func account(d doc) *telemetry.Account {
	id, name, domain := d.str("user.id"), d.str("user.name"), d.str("user.domain")
	if id == "" && name == "" {
		id, name, domain = d.str("process.user.id"), d.str("process.user.name"), d.str("process.user.domain")
	}
	a := &telemetry.Account{ID: id, Name: name}
	if domain != "" && name != "" {
		a.Name = domain + `\` + name
	}
	if strings.Contains(name, "@") { // a user principal name
		a.UPN = name
	}
	if *a == (telemetry.Account{}) {
		return nil
	}
	return a
}

// signature maps the code_signature fields under prefix; see the package
// documentation.
func signature(d doc, prefix string) *telemetry.Signature {
	exists, hasExists := d.flag(prefix + "exists")
	valid, hasValid := d.flag(prefix + "valid")
	trusted, hasTrusted := d.flag(prefix + "trusted")
	subject, team := d.str(prefix+"subject_name"), d.str(prefix+"team_id")
	if hasExists && !exists {
		return &telemetry.Signature{Status: telemetry.SigUnsigned}
	}
	sig := telemetry.Signature{Publisher: subject, TeamID: team}
	switch {
	case hasValid && !valid, hasTrusted && !trusted:
		sig.Status = telemetry.SigInvalid
	case hasValid && valid, hasTrusted && trusted:
		sig.Status = telemetry.SigValid
	default:
		return nil // no verdict: ECS says to leave valid and trusted unpopulated when unchecked
	}
	return &sig
}

func parse(s string) (t time.Time) {
	if s == "" {
		return
	}
	t, _ = telemetry.ParseTime(s)
	return
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if strings.EqualFold(s, want) {
			return true
		}
	}
	return false
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

var _ telemetry.Reader = Read
