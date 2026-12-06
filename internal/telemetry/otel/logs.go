// Package otel reads and writes OpenTelemetry log records in the OTLP JSON
// encoding.
//
// Reading: the files the OpenTelemetry Collector's file exporter writes (and
// an SDK's file or console exporter in the OTLP JSON format) hold one
// ExportLogsServiceRequest per line. Agents that export OpenTelemetry (Claude
// Code, Codex) report their tool decisions, tool results and prompts as log
// records, which this package maps to the action records of 'agent-tag hook'
// (internal/audit), so that an audit does not depend on the agent's hooks.
// The mapping keeps what the hook records and nothing more: prompt text, tool
// arguments, tool output and error messages are never copied, whether the
// agent redacted them or not.
//
// Writing: reconcile verdicts and findings as OTLP JSON log records, with the
// OpenTelemetry GenAI semantic-convention attributes gen_ai.agent.id and
// gen_ai.agent.name and agent-tag's own agent_tag.* attributes. The GenAI
// conventions are at stability "Development"; the attributes here are pinned
// to open-telemetry/semantic-conventions-genai v0.1.0 (see SemconvVersion).
package otel

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Limits on what one log record keeps, so that a hostile file cannot make a
// reader allocate without bound.
const (
	maxAttrs     = 256
	maxValue     = 16 << 10 // bytes of one attribute value kept
	maxDepth     = 4
	maxArrayLen  = 64
	maxBodyBytes = 4 << 10
)

// Resource is the resource attributes of one ExportLogsServiceRequest entry,
// flattened to strings.
type Resource struct {
	Attrs map[string]string
}

// LogRecord is one OTLP log record, flattened: attribute values of every type
// are strings (integers in decimal, arrays and maps as JSON).
type LogRecord struct {
	// Time is timeUnixNano, or observedTimeUnixNano when the record has no
	// event time; zero when neither is set.
	Time time.Time
	// EventName is the record's eventName member (OTLP 1.5 and later).
	EventName string
	// Body is the record's body when it is a string; other bodies are
	// ignored.
	Body  string
	Attrs map[string]string
	// SeverityNumber is the record's severity, 0 when unset.
	SeverityNumber int
}

// Attr returns the attribute key, "" when absent.
func (l LogRecord) Attr(key string) string { return l.Attrs[key] }

// The members of the OTLP JSON encoding that are read. Unknown members are
// ignored, because the encoding is extended with new members (eventName,
// flags, dropped counts) and a reader must not refuse a file for them.
type (
	exportRequest struct {
		ResourceLogs []resourceLogs `json:"resourceLogs"`
	}
	resourceLogs struct {
		Resource  resource    `json:"resource"`
		ScopeLogs []scopeLogs `json:"scopeLogs"`
	}
	resource struct {
		Attributes []keyValue `json:"attributes"`
	}
	scopeLogs struct {
		LogRecords []logRecord `json:"logRecords"`
	}
	logRecord struct {
		TimeUnixNano         json.RawMessage `json:"timeUnixNano"`
		ObservedTimeUnixNano json.RawMessage `json:"observedTimeUnixNano"`
		SeverityNumber       json.RawMessage `json:"severityNumber"`
		EventName            string          `json:"eventName"`
		Body                 *anyValue       `json:"body"`
		Attributes           []keyValue      `json:"attributes"`
	}
	keyValue struct {
		Key   string   `json:"key"`
		Value anyValue `json:"value"`
	}
	anyValue struct {
		StringValue *string         `json:"stringValue"`
		IntValue    json.RawMessage `json:"intValue"`
		DoubleValue *float64        `json:"doubleValue"`
		BoolValue   *bool           `json:"boolValue"`
		ArrayValue  *struct {
			Values []anyValue `json:"values"`
		} `json:"arrayValue"`
		KvlistValue *struct {
			Values []keyValue `json:"values"`
		} `json:"kvlistValue"`
	}
)

// Decode reads one ExportLogsServiceRequest (one line of the file exporter's
// output) and calls fn for each log record with its resource. A record of
// time zero is passed on as it is. It returns an error for input that is not
// an export request.
func Decode(line []byte, fn func(Resource, LogRecord)) error {
	var req exportRequest
	dec := json.NewDecoder(bytes.NewReader(line))
	if err := dec.Decode(&req); err != nil {
		return fmt.Errorf("not an OTLP JSON logs export request: %w", err)
	}
	if req.ResourceLogs == nil {
		return errors.New("not an OTLP JSON logs export request: no resourceLogs member")
	}
	for _, rl := range req.ResourceLogs {
		res := Resource{Attrs: flatten(rl.Resource.Attributes)}
		for _, sl := range rl.ScopeLogs {
			for _, lr := range sl.LogRecords {
				rec := LogRecord{
					Time:      nanos(lr.TimeUnixNano),
					EventName: clip(lr.EventName, 256),
					Attrs:     flatten(lr.Attributes),
				}
				if rec.Time.IsZero() {
					rec.Time = nanos(lr.ObservedTimeUnixNano)
				}
				if n, err := strconv.Atoi(strings.Trim(string(lr.SeverityNumber), `"`)); err == nil {
					rec.SeverityNumber = n
				}
				if lr.Body != nil && lr.Body.StringValue != nil {
					rec.Body = clip(*lr.Body.StringValue, maxBodyBytes)
				}
				fn(res, rec)
			}
		}
	}
	return nil
}

// nanos reads a time of the JSON encoding: Unix nanoseconds as a string (the
// protobuf JSON mapping of fixed64) or as a number. Zero, a malformed value
// and a time before 1970 give the zero time.
func nanos(raw json.RawMessage) time.Time {
	s := strings.Trim(string(raw), `" `)
	if s == "" || s == "null" || s == "0" {
		return time.Time{}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 {
		// A number written in exponent form, as some JSON encoders do.
		f, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil || f <= 0 || f > 9.2e18 {
			return time.Time{}
		}
		n = int64(f)
	}
	return time.Unix(0, n).UTC()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && n < len(s) && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// flatten turns attributes into a map of strings. A key that repeats keeps
// its last value.
func flatten(kvs []keyValue) map[string]string {
	out := make(map[string]string, len(kvs))
	for i, kv := range kvs {
		if i >= maxAttrs {
			break
		}
		if kv.Key == "" {
			continue
		}
		if v, ok := kv.Value.text(0); ok {
			out[clip(kv.Key, 256)] = clip(v, maxValue)
		}
	}
	return out
}

// text renders a value as a string: scalars as they read, arrays and maps as
// JSON. It reports false for an empty value.
func (v anyValue) text(depth int) (string, bool) {
	switch {
	case v.StringValue != nil:
		return *v.StringValue, true
	case len(v.IntValue) > 0:
		return strings.Trim(string(v.IntValue), `"`), true
	case v.DoubleValue != nil:
		return strconv.FormatFloat(*v.DoubleValue, 'g', -1, 64), true
	case v.BoolValue != nil:
		return strconv.FormatBool(*v.BoolValue), true
	case v.ArrayValue != nil && depth < maxDepth:
		items := make([]any, 0, len(v.ArrayValue.Values))
		for i, e := range v.ArrayValue.Values {
			if i >= maxArrayLen {
				break
			}
			items = append(items, e.json(depth+1))
		}
		b, _ := json.Marshal(items)
		return string(b), true
	case v.KvlistValue != nil && depth < maxDepth:
		m := map[string]any{}
		for i, e := range v.KvlistValue.Values {
			if i >= maxArrayLen {
				break
			}
			m[e.Key] = e.Value.json(depth + 1)
		}
		b, _ := json.Marshal(m)
		return string(b), true
	}
	return "", false
}

// json renders a value as a JSON value, for the text of an array or map.
func (v anyValue) json(depth int) any {
	switch {
	case v.StringValue != nil:
		return *v.StringValue
	case len(v.IntValue) > 0:
		s := strings.Trim(string(v.IntValue), `"`)
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n
		}
		return s
	case v.DoubleValue != nil:
		return *v.DoubleValue
	case v.BoolValue != nil:
		return *v.BoolValue
	}
	if s, ok := v.text(depth); ok {
		return json.RawMessage(s)
	}
	return nil
}
