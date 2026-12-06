package otel

import (
	"bytes"
	"encoding/json"
	"strconv"
	"time"
)

// Entry is one log record for the OTLP exporter of 'agent-tag forward': any
// event of the logs, not only a verdict or a finding. The record's attributes
// are the event's members under agent_tag.* (and gen_ai.agent.* for the
// agent), in the order given.
type Entry struct {
	Time   time.Time
	Device string
	// Name is the eventName of the record: "agent_tag.verdict",
	// "agent_tag.action" and so on.
	Name string
	// Severity is the OCSF severity id (1 informational to 5 critical); it is
	// written as the OTLP severity number and text.
	Severity int
	Body     string
	Attrs    []Attr
}

// Attr is one attribute: a string, an integer or a boolean.
type Attr struct {
	Key string
	Str string
	Int int64
	// Kind says which value is set: 's', 'i' or 'b'.
	Kind byte
	Bool bool
}

// String returns a string attribute.
func String(k, v string) Attr { return Attr{Key: k, Str: v, Kind: 's'} }

// Int returns an integer attribute.
func Int(k string, n int64) Attr { return Attr{Key: k, Int: n, Kind: 'i'} }

// Bool returns a boolean attribute.
func Bool(k string, b bool) Attr { return Attr{Key: k, Bool: b, Kind: 'b'} }

// severityOf maps an OCSF severity id to the OTLP severity number and text.
func severityOf(id int) (int, string) {
	switch {
	case id >= 5:
		return 21, "FATAL"
	case id == 4:
		return severityError, "ERROR"
	case id == 3:
		return severityWarn, "WARN"
	case id == 2:
		return 10, "INFO2"
	}
	return severityInfo, "INFO"
}

func (e Entry) record() outLogRecord {
	var a attrs
	for _, at := range e.Attrs {
		switch at.Kind {
		case 's':
			a.str(at.Key, at.Str)
		case 'i':
			s := strconv.FormatInt(at.Int, 10)
			a = append(a, outKV{Key: at.Key, Value: outAny{IntValue: &s}})
		case 'b':
			a = append(a, kvBool(at.Key, at.Bool))
		}
	}
	num, text := severityOf(e.Severity)
	return outLogRecord{
		TimeUnixNano: nano(e.Time), ObservedTimeUnixNano: nano(e.Time), SeverityNumber: num, SeverityText: text,
		Body: outBody{e.Body}, Attributes: a, EventName: e.Name,
	}
}

// EncodeLogs returns the entries as one OTLP/HTTP JSON export request
// (ExportLogsServiceRequest), the body of a POST to /v1/logs: one resource per
// device (host.name, service.name agent-tag), the entries in the order given
// within a device. version is agent-tag's version.
func EncodeLogs(version string, entries []Entry) ([]byte, error) {
	g := newGroups()
	for _, e := range entries {
		g.add(e.Device, e.record())
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(g.request(version)); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
