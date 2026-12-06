package sentinel

// The "sentinel-logs" event target: 'agent-tag forward' sends the events of
// the launch, action and gateway logs to the custom table AgentTag_CL of a
// Log Analytics workspace (Microsoft Sentinel) through the Azure Monitor Logs
// Ingestion API, where the verdict rules and workbooks read them with
// KQL instead of from the watchlist.
//
//	POST {endpoint}/dataCollectionRules/{dcr_id}/streams/{stream}?api-version=2023-01-01
//	Authorization: Bearer <token>        (Entra client credentials, scope https://monitor.azure.com/.default)
//	Content-Type: application/json
//	[ {...}, {...} ]                     (a JSON array of records shaped like the stream)
//
// What the documentation says about it (read 2026-12-06):
//
//   - The endpoint is the data collection endpoint (DCE) or, for a DCR created
//     with "kind": "Direct" since 2024-03-31, the DCR's own logsIngestion
//     endpoint; 'agent-tag sentinel dcr' writes a template with a DCE.
//   - The call is limited to 1 MB, compressed or not; a field value to 64 KB (the
//     events cut every field at 1 KB); a DCR takes 2 GB and 12,000 requests per
//     minute, and answers 429 with Retry-After beyond that. The target cuts a
//     batch into calls of at most 1,000,000 bytes and retries 429 and 5xx after
//     the wait the service names or an exponential back-off.
//   - The identity needs the role Monitoring Metrics Publisher on the DCR.
//   - A custom table's name ends in _CL and a column name starts with a letter
//     and has at most 45 letters, digits and underscores; id, Type, Title,
//     TenantId, UniqueId and _ResourceId are reserved. The records use the
//     members of siemfmt.Columns, with "time" as TimeGenerated.
//   - The Logs Ingestion API enforces TLS 1.2 or later since 2026-03-01.
//
// Sources:
//
//   - https://learn.microsoft.com/en-us/azure/azure-monitor/logs/logs-ingestion-api-overview
//   - https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/service-limits (Logs Ingestion API)
//   - https://learn.microsoft.com/en-us/azure/azure-monitor/logs/set-up-logs-ingestion-api-prerequisites
//
// The connector is contract-tested against an httptest server replaying
// those shapes; it has not been tested against a live workspace.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/defender"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// Constants of the Logs Ingestion API and the table.
const (
	// LogsType is the target type.
	LogsType = "sentinel-logs"
	// LogsAPIVersion is the api-version of the upload call.
	LogsAPIVersion = "2023-01-01"
	// DefaultMonitorURL is the audience of the token, Azure public cloud.
	DefaultMonitorURL = "https://monitor.azure.com"
	// TableName is the custom table the events go to.
	TableName = "AgentTag_CL"
	// StreamName is the stream of the data collection rule.
	StreamName = "Custom-" + TableName
	// MaxCallBytes is the documented 1 MB of one call.
	MaxCallBytes = 1_000_000
	// DefaultMaxBatchEvents is the records of one call.
	DefaultMaxBatchEvents = 1000
)

type logsConfig struct {
	TenantID       string              `json:"tenant_id"`
	ClientID       string              `json:"client_id"`
	ClientSecret   connector.SecretRef `json:"client_secret"`
	Endpoint       string              `json:"endpoint"`
	DCRID          string              `json:"dcr_id"`
	Stream         string              `json:"stream"`
	MonitorURL     string              `json:"monitor_url"`
	LoginURL       string              `json:"login_url"`
	MaxBatchEvents int                 `json:"max_batch_events"`
	TLS            connector.TLS       `json:"tls"`
}

type logs struct {
	env    *connector.Env
	client *connector.Client
	auth   connector.Auth
	url    string
	base   string
	max    int
}

var idName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// NewLogsTarget builds the "sentinel-logs" target.
func NewLogsTarget(raw json.RawMessage, env *connector.Env) (connector.EventTarget, error) {
	var cfg logsConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	if err := defender.CheckApp(env, cfg.TenantID, cfg.ClientID); err != nil {
		return nil, err
	}
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return nil, fmt.Errorf("%s: endpoint %q: want the data collection endpoint's URL, such as https://dce-name-abcd.westeurope-1.ingest.monitor.azure.com", env.Name, connector.SafeURL(cfg.Endpoint))
	}
	if err := connector.CheckScheme(cfg.Endpoint); err != nil {
		return nil, fmt.Errorf("%s: endpoint: %w", env.Name, err)
	}
	if p := strings.Trim(u.Path, "/"); p != "" {
		return nil, fmt.Errorf("%s: endpoint %q: give the endpoint's host only, without a path (the target adds the rule and the stream)", env.Name, connector.SafeURL(cfg.Endpoint))
	}
	if !idName.MatchString(cfg.DCRID) {
		return nil, fmt.Errorf(`%s: dcr_id %q: want the DCR's immutable id, "dcr-" and 32 hex digits (Overview of the DCR, or the output dcrImmutableId of the template)`, env.Name, cfg.DCRID)
	}
	if cfg.Stream == "" {
		cfg.Stream = StreamName
	}
	if !idName.MatchString(cfg.Stream) {
		return nil, fmt.Errorf("%s: stream %q: not a stream name", env.Name, cfg.Stream)
	}
	if cfg.MaxBatchEvents == 0 {
		cfg.MaxBatchEvents = DefaultMaxBatchEvents
	}
	if cfg.MaxBatchEvents < 1 || cfg.MaxBatchEvents > 100_000 {
		return nil, fmt.Errorf("%s: max_batch_events %d: want 1 to 100000", env.Name, cfg.MaxBatchEvents)
	}
	secret, err := env.Secret(cfg.ClientSecret, "client_secret")
	if err != nil {
		return nil, err
	}
	monitor := cfg.MonitorURL
	if monitor == "" {
		monitor = DefaultMonitorURL
	}
	monitor, login, err := defender.Endpoints(env, monitor, cfg.LoginURL)
	if err != nil {
		return nil, err
	}
	t := &logs{env: env, max: cfg.MaxBatchEvents, base: strings.TrimRight(u.String(), "/")}
	if t.client, err = env.Client(cfg.TLS); err != nil {
		return nil, err
	}
	t.auth = defender.NewAuth(t.client, login, cfg.TenantID, cfg.ClientID, secret, monitor)
	t.url = fmt.Sprintf("%s/dataCollectionRules/%s/streams/%s?api-version=%s", t.base, url.PathEscape(cfg.DCRID), url.PathEscape(cfg.Stream), LogsAPIVersion)
	return t, nil
}

// row is one record of the stream: the flat record of the event with "time"
// as TimeGenerated.
func row(e *siemfmt.Event) ([]byte, error) {
	m := e.Record()
	if t, ok := m["time"]; ok {
		m["TimeGenerated"] = t
		delete(m, "time")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Send uploads the events in calls of at most 1,000,000 bytes.
func (t *logs) Send(ctx context.Context, events []siemfmt.Event) (connector.Delivery, error) {
	items := make([][]byte, len(events))
	sizes := make([]int, len(events))
	for i := range events {
		b, err := row(&events[i])
		if err != nil {
			return connector.Delivery{}, fmt.Errorf("%s: encode event %s: %w", t.env.Name, events[i].ID(), err)
		}
		items[i], sizes[i] = b, len(b)
	}
	var d connector.Delivery
	for _, c := range connector.Chunks(sizes, 2, 1, MaxCallBytes, t.max) {
		if c.Oversize {
			t.env.Log("dropped event %s: %d bytes, over the 1 MB of a call", events[c.From].ID(), sizes[c.From])
			d.Done, d.Dropped = c.To, d.Dropped+1
			continue
		}
		body := append([]byte{'['}, bytes.Join(items[c.From:c.To], []byte{','})...)
		body = append(body, ']')
		_, err := t.client.Do(ctx, &connector.Request{
			Method: http.MethodPost, URL: t.url, Auth: t.auth, Retry5xx: true,
			Header: http.Header{"Content-Type": {"application/json"}},
			Body:   body,
		})
		if err != nil {
			return d, fmt.Errorf("%s: %w", t.env.Name, err)
		}
		d.Done = c.To
	}
	return d, nil
}

// Check gets a token (the app registration and its secret work) and reaches
// the endpoint: any answer below 500 proves the host answers.
func (t *logs) Check(ctx context.Context) error {
	h := http.Header{}
	if err := t.auth.Apply(ctx, h); err != nil {
		return fmt.Errorf("%s: token: %w", t.env.Name, err)
	}
	_, err := t.client.Do(ctx, &connector.Request{Method: http.MethodGet, URL: t.base + "/", Header: http.Header{"Accept": {"application/json"}}})
	var he *connector.HTTPError
	if errors.As(err, &he) && he.Status < 500 {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%s: endpoint: %w", t.env.Name, err)
	}
	return nil
}
