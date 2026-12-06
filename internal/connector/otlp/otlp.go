// Package otlp sends the events of 'agent-tag forward' to an OpenTelemetry
// collector or any other OTLP/HTTP logs endpoint (target type "otlp-http").
//
// What it sends, and what the OTLP specification says about it (read
// 2026-12-06, opentelemetry.io/docs/specs/otlp):
//
//   - POST {url}/v1/logs with Content-Type application/json: the JSON
//     Protobuf encoding of an ExportLogsServiceRequest, the same encoder as
//     'agent-tag report --otlp' (internal/telemetry/otel). One resource per
//     device (host.name, service.name agent-tag); each event is a log record
//     whose eventName is agent_tag.<kind>, whose severity follows the event's
//     (informational to critical), and whose attributes are the members of the
//     flat record under agent_tag.*, with the agent's tag id as
//     gen_ai.agent.id and its name as gen_ai.agent.name, as the verdict
//     records of the report write them.
//   - 200 is success. When the body has a partialSuccess with rejected log
//     records the client must not retry; the target logs the number and
//     goes on, because sending the same records again cannot help.
//   - 429, 502, 503 and 504 are retryable and are retried after the back-off
//     of the connector client, honouring Retry-After; every other 4xx and 5xx
//     is not retried and stops the forward.
//   - Authentication is whatever the endpoint wants: "headers" maps header
//     names to secrets ("Authorization": "env:OTLP_AUTH" where the variable
//     holds "Bearer <token>"). The header values are secrets: they come from the
//     environment or a file and never appear in a log.
//
// The target sends JSON, not Protobuf, and no gzip; the Collector's otlp
// receiver and most backends take it. It is contract-tested against an
// httptest server replaying the specification's shapes; it has not been
// tested against a live collector.
package otlp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
	"github.com/petrhromadka/agent-tag/internal/telemetry/otel"
)

// Type is the target type.
const Type = "otlp-http"

// Defaults.
const (
	// LogsPath is the default path of log data, appended to the URL.
	LogsPath = "/v1/logs"
	// DefaultMaxBatchEvents is the log records of one request.
	DefaultMaxBatchEvents = 500
	// DefaultMaxBatchBytes is the size of one request; the specification
	// recommends clients stay under 64 MiB and servers commonly take 4 MiB.
	DefaultMaxBatchBytes = 2_000_000
)

type config struct {
	URL            string                         `json:"url"`
	Headers        map[string]connector.SecretRef `json:"headers"`
	MaxBatchEvents int                            `json:"max_batch_events"`
	MaxBatchBytes  int                            `json:"max_batch_bytes"`
	TLS            connector.TLS                  `json:"tls"`
}

type target struct {
	env     *connector.Env
	client  *connector.Client
	auth    connector.Auth
	url     string
	maxEv   int
	maxByte int
}

// headerAuth sets the configured headers.
type headerAuth struct{ headers map[string]connector.Secret }

func (h headerAuth) Apply(_ context.Context, hdr http.Header) error {
	for k, v := range h.headers {
		hdr.Set(k, v.Reveal())
	}
	return nil
}

func (headerAuth) Invalidate() {}

// NewTarget builds the "otlp-http" target.
func NewTarget(raw json.RawMessage, env *connector.Env) (connector.EventTarget, error) {
	var cfg config
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%s: url %q: want the endpoint's base URL such as https://collector.example.com:4318 (the target adds %s)", env.Name, connector.SafeURL(cfg.URL), LogsPath)
	}
	if err := connector.CheckScheme(cfg.URL); err != nil {
		return nil, fmt.Errorf("%s: url: %w", env.Name, err)
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("%s: url %q: no query or fragment", env.Name, connector.SafeURL(cfg.URL))
	}
	t := &target{env: env, maxEv: cfg.MaxBatchEvents, maxByte: cfg.MaxBatchBytes}
	if t.maxEv == 0 {
		t.maxEv = DefaultMaxBatchEvents
	}
	if t.maxEv < 1 || t.maxEv > 100_000 {
		return nil, fmt.Errorf("%s: max_batch_events %d: want 1 to 100000", env.Name, t.maxEv)
	}
	if t.maxByte == 0 {
		t.maxByte = DefaultMaxBatchBytes
	}
	if t.maxByte < 4096 || t.maxByte > 64<<20 {
		return nil, fmt.Errorf("%s: max_batch_bytes %d: want 4096 to 67108864", env.Name, t.maxByte)
	}
	names := make([]string, 0, len(cfg.Headers))
	for name := range cfg.Headers {
		names = append(names, name)
	}
	sort.Strings(names)
	auth := headerAuth{headers: map[string]connector.Secret{}}
	for _, name := range names {
		if name == "" || strings.ContainsAny(name, " \t:\r\n") || strings.EqualFold(name, "Content-Type") {
			return nil, fmt.Errorf("%s: headers: %q is not a header name that can be set", env.Name, name)
		}
		s, err := env.Secret(cfg.Headers[name], "headers."+name)
		if err != nil {
			return nil, err
		}
		auth.headers[name] = s
	}
	if len(auth.headers) > 0 {
		t.auth = auth
	}
	if t.client, err = env.Client(cfg.TLS); err != nil {
		return nil, err
	}
	t.url = strings.TrimRight(u.String(), "/") + LogsPath
	return t, nil
}

// Entry turns an event into an OTLP log record.
func Entry(e *siemfmt.Event) otel.Entry {
	rec := e.Record()
	var attrs []otel.Attr
	for _, c := range siemfmt.Columns {
		v, ok := rec[c.Name]
		if !ok {
			continue
		}
		var key string
		switch c.Name {
		case "time", "device", "severity", "severity_id", "event_title":
			continue // the record's time, its resource and its severity
		case "tag_id":
			key = otel.KeyAgentID
			if e.Verdict == "claim-invalid" {
				// The tag id of a claim that does not hold is the claimer's word,
				// not the agent's identity.
				key = otel.KeyClaimedTag
			}
		case "agent":
			key = otel.KeyAgentName
			if e.Verdict == "claim-invalid" {
				continue
			}
		case "pid":
			key = "process.pid"
		case "image":
			key = "process.executable.path"
		case "start":
			key = "process.creation.time"
		default:
			key = "agent_tag." + c.Name
		}
		switch x := v.(type) {
		case string:
			attrs = append(attrs, otel.String(key, x))
		case int64:
			attrs = append(attrs, otel.Int(key, x))
		case bool:
			attrs = append(attrs, otel.Bool(key, x))
		}
	}
	return otel.Entry{
		Time: e.Time, Device: e.Device, Name: "agent_tag." + string(e.Kind), Severity: e.Severity(),
		Body: siemfmt.Clean(e.Title(), siemfmt.MaxText), Attrs: attrs,
	}
}

// Send posts the events in requests of at most max_batch_events records and
// max_batch_bytes bytes.
func (t *target) Send(ctx context.Context, events []siemfmt.Event) (connector.Delivery, error) {
	entries := make([]otel.Entry, len(events))
	sizes := make([]int, len(events))
	for i := range events {
		entries[i] = Entry(&events[i])
		// An estimate of the record's share of the request: the JSON of the
		// record is about the size of its text.
		n := 400 + len(entries[i].Body)
		for _, a := range entries[i].Attrs {
			n += 40 + len(a.Key) + len(a.Str)
		}
		sizes[i] = n
	}
	var d connector.Delivery
	for _, c := range connector.Chunks(sizes, 1024, 0, t.maxByte, t.maxEv) {
		if c.Oversize {
			t.env.Log("dropped event %s: about %d bytes, over the %d bytes of a request (max_batch_bytes)", events[c.From].ID(), sizes[c.From], t.maxByte)
			d.Done, d.Dropped = c.To, d.Dropped+1
			continue
		}
		body, err := otel.EncodeLogs(t.env.Version, entries[c.From:c.To])
		if err != nil {
			return d, fmt.Errorf("%s: %w", t.env.Name, err)
		}
		if err := t.post(ctx, body); err != nil {
			return d, err
		}
		d.Done = c.To
	}
	return d, nil
}

// export is the part of an ExportLogsServiceResponse the target reads.
type export struct {
	PartialSuccess *struct {
		Rejected json.RawMessage `json:"rejectedLogRecords"`
		Message  string          `json:"errorMessage"`
	} `json:"partialSuccess"`
}

func (t *target) post(ctx context.Context, body []byte) error {
	resp, err := t.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: t.url, Auth: t.auth,
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
		Body:   body,
	})
	if err != nil {
		return fmt.Errorf("%s: %w", t.env.Name, err)
	}
	var x export
	if json.Unmarshal(resp.Body, &x) == nil && x.PartialSuccess != nil {
		n := strings.Trim(string(x.PartialSuccess.Rejected), `"`)
		if r, _ := strconv.ParseInt(n, 10, 64); r > 0 {
			t.env.Log("the endpoint rejected %d log records of a request: %s", r, siemfmt.Clean(x.PartialSuccess.Message, 300))
		}
	}
	return nil
}

// Check sends a request with no log records, which a server answers with
// success.
func (t *target) Check(ctx context.Context) error {
	_, err := t.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: t.url, Auth: t.auth,
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
		Body:   []byte(`{"resourceLogs":[]}`),
	})
	if err != nil {
		return fmt.Errorf("%s: %w", t.env.Name, err)
	}
	return nil
}
