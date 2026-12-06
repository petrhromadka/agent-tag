// Package splunk sends the events of 'agent-tag forward' to a Splunk HTTP
// Event Collector (target type "splunk-hec").
//
// What it sends, and what Splunk's documentation says about it (read
// 2026-12-06):
//
//   - POST {url}/services/collector/event with "Authorization: Splunk <token>"
//     and a body of JSON event objects stacked one after the other: the batch
//     protocol of the endpoint. Each object is
//     {"time": <epoch seconds with milliseconds>, "host", "source",
//     "sourcetype", "index", "event": {...}}; the metadata keys are the
//     documented ones, all optional, and a key left out takes the token's
//     value. The sourcetype is agent-tag:<kind> (agent-tag:verdict,
//     agent-tag:finding, agent-tag:enforcement, agent-tag:action,
//     agent-tag:approval, agent-tag:gateway), and the event is the flat record
//     of siemfmt.Event.Record: the same members the Splunk add-on of
//     'agent-tag rules --format splunk' aliases to the CIM fields.
//   - HEC answers {"text":"Success","code":0} with 200. 503 ("Server is
//     busy", "HEC is unhealthy, queues are full") and 429 are retried after the
//     back-off of the connector client, honouring Retry-After; so is any other
//     5xx. A 400 (Incorrect index, Invalid data format) and 401 or 403 (token)
//     are not retried and stop the forward with Splunk's message.
//   - GET {url}/services/collector/health answers 200 "HEC is healthy"; it is
//     what 'doctor' asks, and then a request with no event ({}), which a
//     collector answers with 400 "Event field is required" after it has
//     checked the token (401 or 403 when the token is wrong): the token is
//     proved without indexing anything.
//   - A request holds at most 1,000,000 bytes by default (max_content_length of
//     limits.conf, 5,000,000 on newer releases), so the target cuts a batch
//     into requests of that size; max_batch_bytes raises it for a collector
//     that has been configured for more.
//   - HEC does not deduplicate. A batch that Splunk indexed and whose answer
//     was lost is sent again; every event carries event_id, the same for the
//     same record, for a search to deduplicate on.
//
// Sources:
//
//   - https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/format-events-for-http-event-collector
//   - https://help.splunk.com/en/splunk-cloud-platform/get-started/get-data-in/10.5.2605/get-data-with-http-event-collector/troubleshoot-http-event-collector (status codes)
//
// The connector is contract-tested against an httptest server replaying
// those shapes; it has not been tested against a live Splunk.
package splunk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// Type is the target type.
const Type = "splunk-hec"

// Defaults and limits.
const (
	// EventPath is the HEC endpoint events are posted to.
	EventPath = "/services/collector/event"
	// HealthPath is the endpoint 'doctor' asks.
	HealthPath = "/services/collector/health"
	// DefaultSource is the source of the events.
	DefaultSource = "agent-tag"
	// DefaultMaxBatchBytes is the size of one request: Splunk's default
	// max_content_length for older releases.
	DefaultMaxBatchBytes = 1_000_000
	// DefaultMaxBatchEvents is the events of one request.
	DefaultMaxBatchEvents = 500
)

type config struct {
	URL            string              `json:"url"`
	Token          connector.SecretRef `json:"token"`
	Index          string              `json:"index"`
	Source         string              `json:"source"`
	Host           string              `json:"host"`
	MaxBatchBytes  int                 `json:"max_batch_bytes"`
	MaxBatchEvents int                 `json:"max_batch_events"`
	TLS            connector.TLS       `json:"tls"`
}

type target struct {
	env    *connector.Env
	client *connector.Client
	auth   connector.Auth
	base   string
	cfg    config
}

// NewTarget builds the "splunk-hec" target.
func NewTarget(raw json.RawMessage, env *connector.Env) (connector.EventTarget, error) {
	var cfg config
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%s: url %q: want the HEC base URL such as https://splunk.example.com:8088", env.Name, connector.SafeURL(cfg.URL))
	}
	if err := connector.CheckScheme(cfg.URL); err != nil {
		return nil, fmt.Errorf("%s: url: %w", env.Name, err)
	}
	if p := strings.Trim(u.Path, "/"); p != "" {
		return nil, fmt.Errorf("%s: url %q: give the base URL only; the target adds %s", env.Name, connector.SafeURL(cfg.URL), EventPath)
	}
	if cfg.Source == "" {
		cfg.Source = DefaultSource
	}
	if cfg.MaxBatchBytes == 0 {
		cfg.MaxBatchBytes = DefaultMaxBatchBytes
	}
	if cfg.MaxBatchBytes < 1024 || cfg.MaxBatchBytes > 100_000_000 {
		return nil, fmt.Errorf("%s: max_batch_bytes %d: want 1024 to 100000000", env.Name, cfg.MaxBatchBytes)
	}
	if cfg.MaxBatchEvents == 0 {
		cfg.MaxBatchEvents = DefaultMaxBatchEvents
	}
	if cfg.MaxBatchEvents < 1 || cfg.MaxBatchEvents > 100_000 {
		return nil, fmt.Errorf("%s: max_batch_events %d: want 1 to 100000", env.Name, cfg.MaxBatchEvents)
	}
	secret, err := env.Secret(cfg.Token, "token")
	if err != nil {
		return nil, err
	}
	t := &target{env: env, cfg: cfg, base: strings.TrimRight(u.String(), "/")}
	t.auth = connector.HeaderAuth{Name: "Authorization", Prefix: "Splunk ", Value: secret}
	if t.client, err = env.Client(cfg.TLS); err != nil {
		return nil, err
	}
	return t, nil
}

// envelope is one event as HEC takes it; the order of the members is the
// order of the fields.
type envelope struct {
	Time       json.Number    `json:"time"`
	Host       string         `json:"host,omitempty"`
	Source     string         `json:"source"`
	SourceType string         `json:"sourcetype"`
	Index      string         `json:"index,omitempty"`
	Event      map[string]any `json:"event"`
}

func (t *target) encode(e *siemfmt.Event) ([]byte, error) {
	env := envelope{
		Time:       json.Number(strconv.FormatFloat(float64(e.Time.UnixMilli())/1000, 'f', 3, 64)),
		Host:       t.cfg.Host,
		Source:     t.cfg.Source,
		SourceType: e.SourceType(),
		Index:      t.cfg.Index,
		Event:      e.Record(),
	}
	if env.Host == "" {
		env.Host = siemfmt.Clean(e.Device, siemfmt.MaxName)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(env); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

type answer struct {
	Text string `json:"text"`
	Code int    `json:"code"`
}

// Send posts the events in requests of at most max_batch_bytes and
// max_batch_events.
func (t *target) Send(ctx context.Context, events []siemfmt.Event) (connector.Delivery, error) {
	items := make([][]byte, len(events))
	sizes := make([]int, len(events))
	for i := range events {
		b, err := t.encode(&events[i])
		if err != nil {
			return connector.Delivery{}, fmt.Errorf("%s: encode event %s: %w", t.env.Name, events[i].ID(), err)
		}
		items[i], sizes[i] = b, len(b)
	}
	var d connector.Delivery
	for _, c := range connector.Chunks(sizes, 0, 1, t.cfg.MaxBatchBytes, t.cfg.MaxBatchEvents) {
		if c.Oversize {
			t.env.Log("dropped event %s: %d bytes, over the %d bytes of a request (max_batch_bytes)", events[c.From].ID(), sizes[c.From], t.cfg.MaxBatchBytes)
			d.Done, d.Dropped = c.To, d.Dropped+1
			continue
		}
		body := bytes.Join(items[c.From:c.To], []byte("\n"))
		if err := t.post(ctx, body); err != nil {
			return d, err
		}
		d.Done = c.To
	}
	return d, nil
}

func (t *target) post(ctx context.Context, body []byte) error {
	_, err := t.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: t.base + EventPath, Auth: t.auth, Retry5xx: true,
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
		Body:   body,
	})
	if err != nil {
		return fmt.Errorf("%s: %w", t.env.Name, err)
	}
	return nil
}

// Check asks the collector's health endpoint, then proves the token with a
// request that carries no event.
func (t *target) Check(ctx context.Context) error {
	if _, err := t.client.Do(ctx, &connector.Request{
		Method: http.MethodGet, URL: t.base + HealthPath, Header: http.Header{"Accept": {"application/json"}},
	}); err != nil {
		return fmt.Errorf("%s: health: %w", t.env.Name, err)
	}
	resp, err := t.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: t.base + EventPath, Auth: t.auth,
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
		Body:   []byte("{}"), OK: []int{http.StatusOK, http.StatusBadRequest},
	})
	if err != nil {
		return fmt.Errorf("%s: token: %w", t.env.Name, err)
	}
	var a answer
	_ = json.Unmarshal(resp.Body, &a)
	// 12 "Event field is required" and 13 "Event field cannot be blank" come
	// after the token has been accepted; any other 400 is about the data.
	if resp.Status == http.StatusBadRequest && a.Code != 12 && a.Code != 13 {
		return fmt.Errorf("%s: the collector answered 400 %q (code %d) to an empty request", t.env.Name, a.Text, a.Code)
	}
	return nil
}
