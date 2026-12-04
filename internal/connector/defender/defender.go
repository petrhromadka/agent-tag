// Package defender pulls the process creations of Microsoft Defender XDR for
// 'agent-tag reconcile --from' with the advanced hunting API of Microsoft
// Graph (source type "defender"), and deploys the verdict rules as Defender
// custom detections (target type "defender-detections", detections.go).
//
// Source: it sends the query rules/kql/reconcile-export.kql (or the file of
// the query_file option) to
//
//	POST https://graph.microsoft.com/v1.0/security/runHuntingQuery
//	{"Query": "..."}
//
// with an app registration and the client credentials grant against
// https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token (scope
// https://graph.microsoft.com/.default; application permission
// ThreatHunting.Read.All). The three "let" lines of the query that set the
// time range (lookback, windowEnd, windowStart) are replaced so the query
// covers exactly the slice asked for, as datetime() literals in UTC. The
// response {"schema": [...], "results": [...]} is read by
// internal/telemetry/defender, so the field mapping stays in one place.
//
// What the API does and does not do (read 2026-12-04):
//
//   - The request body takes Query, and optionally Timespan (an ISO 8601
//     duration such as P90D or an interval) and workspaceId. The connector
//     sends no Timespan: the time range is in the query, and the API's
//     default range is 30 days, so a window older than that returns nothing.
//     Defender keeps 30 days of hunting data (more with a licence); the
//     reconciler should run well inside it.
//   - Limits: at most 100,000 rows and 50 MB per response; a request that runs
//     for more than three minutes times out; at least 45 calls per minute per
//     tenant (the number varies with tenant size); each tenant has a CPU
//     allocation and a query is blocked until the next 15 minute cycle when it
//     is used up. A 429 means one of the last two; the body says which. The
//     documentation does not say whether 429 carries Retry-After; when it
//     does, the HTTP client honours it, otherwise it backs off.
//   - The API has no cursor. The connector queries slices of at most the
//     slice option (6 hours), asks for page_limit+1 rows (default 10000, to
//     stay under 50 MB with long command lines), and when a slice comes back
//     with more than page_limit rows it splits the slice in halves
//     (connector.Slicer) until each fits. A slice shorter than one second
//     that is still too large is an error.
//   - Defender hunting data is not retained forever, and a record shows up in
//     the table some minutes after the event; each checkpointed pull starts
//     again a little before the previous one ended (reconcile's --overlap,
//     15 minutes by default), so late records are picked up by the next run.
//
// Sources followed (read 2026-12-04):
//
//   - https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery
//   - https://learn.microsoft.com/en-us/graph/api/resources/security-api-overview
//     (advanced hunting quotas and resource allocation)
//   - https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-client-creds-grant-flow
//
// The connector is contract-tested against httptest servers replaying the
// documented response shapes and the adapter's fixture; it has not been
// tested against a live tenant.
package defender

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	tdefender "github.com/petrhromadka/agent-tag/internal/telemetry/defender"
	"github.com/petrhromadka/agent-tag/rules"
)

// Defaults of the source.
const (
	DefaultGraphURL  = "https://graph.microsoft.com"
	DefaultLoginURL  = "https://login.microsoftonline.com"
	DefaultSlice     = 6 * time.Hour
	DefaultPageLimit = 10000
	// maxPageLimit is the API's own row limit minus the extra row that
	// detects a full page.
	maxPageLimit = 99999
	exportQuery  = "kql/reconcile-export.kql"
)

type sourceConfig struct {
	TenantID     string              `json:"tenant_id"`
	ClientID     string              `json:"client_id"`
	ClientSecret connector.SecretRef `json:"client_secret"`
	QueryFile    string              `json:"query_file"`
	Slice        string              `json:"slice"`
	PageLimit    int                 `json:"page_limit"`
	GraphURL     string              `json:"graph_url"`
	LoginURL     string              `json:"login_url"`
	TLS          connector.TLS       `json:"tls"`
}

type source struct {
	env       *connector.Env
	client    *connector.Client
	auth      connector.Auth
	endpoint  string
	query     string
	slice     time.Duration
	pageLimit int
}

// NewSource builds the "defender" source.
func NewSource(raw json.RawMessage, env *connector.Env) (connector.Source, error) {
	var cfg sourceConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	if err := CheckApp(env, cfg.TenantID, cfg.ClientID); err != nil {
		return nil, err
	}
	s := &source{env: env, slice: DefaultSlice, pageLimit: cfg.PageLimit}
	if cfg.Slice != "" {
		d, err := time.ParseDuration(cfg.Slice)
		if err != nil || d < time.Minute {
			return nil, fmt.Errorf("%s: slice %q: want a duration of at least 1m such as \"6h\"", env.Name, cfg.Slice)
		}
		s.slice = d
	}
	if s.pageLimit == 0 {
		s.pageLimit = DefaultPageLimit
	}
	if s.pageLimit < 1 || s.pageLimit > maxPageLimit {
		return nil, fmt.Errorf("%s: page_limit %d: want 1 to %d (the API returns at most 100000 rows)", env.Name, s.pageLimit, maxPageLimit)
	}
	q := rules.File(exportQuery)
	if cfg.QueryFile != "" {
		b, err := os.ReadFile(env.Path(cfg.QueryFile))
		if err != nil {
			return nil, fmt.Errorf("%s: query_file: %w", env.Name, err)
		}
		q = b
	}
	s.query = string(q)
	if _, err := SetWindow(s.query, connector.Window{From: time.Unix(0, 0), To: time.Unix(60, 0)}); err != nil {
		if cfg.QueryFile != "" {
			return nil, fmt.Errorf("%s: query_file %s: %w", env.Name, cfg.QueryFile, err)
		}
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	secret, err := env.Secret(cfg.ClientSecret, "client_secret")
	if err != nil {
		return nil, err
	}
	graph, login, err := Endpoints(env, cfg.GraphURL, cfg.LoginURL)
	if err != nil {
		return nil, err
	}
	s.client, err = env.Client(cfg.TLS)
	if err != nil {
		return nil, err
	}
	s.auth = NewAuth(s.client, login, cfg.TenantID, cfg.ClientID, secret, graph)
	s.endpoint = graph + "/v1.0/security/runHuntingQuery"
	return s, nil
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// CheckApp validates the identifiers that go into a URL or a form.
func CheckApp(env *connector.Env, tenant, client string) error {
	if !idPattern.MatchString(tenant) {
		return fmt.Errorf(`%s: tenant_id %q: want the tenant's GUID or domain name`, env.Name, tenant)
	}
	if client == "" {
		return fmt.Errorf("%s: client_id: missing (the application ID of the app registration)", env.Name)
	}
	return nil
}

// Endpoints applies the defaults of the Graph and login URLs and validates them.
func Endpoints(env *connector.Env, graph, login string) (string, string, error) {
	if graph == "" {
		graph = DefaultGraphURL
	}
	if login == "" {
		login = DefaultLoginURL
	}
	for name, v := range map[string]string{"graph_url": graph, "login_url": login} {
		u, err := url.Parse(v)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return "", "", fmt.Errorf("%s: %s %q: want an absolute URL such as %s", env.Name, name, connector.SafeURL(v), DefaultGraphURL)
		}
	}
	return strings.TrimRight(graph, "/"), strings.TrimRight(login, "/"), nil
}

// NewAuth returns the Bearer authentication of an app registration with the
// client credentials grant, for the Graph at graphURL (scope
// <graphURL>/.default). The detections target uses it too.
func NewAuth(c *connector.Client, loginURL, tenant, clientID string, secret connector.Secret, graphURL string) connector.Auth {
	cc := &connector.ClientCredentials{
		Client:   c,
		TokenURL: loginURL + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token",
		ClientID: clientID,
		Secret:   secret,
		Scope:    graphURL + "/.default",
	}
	return cc.Bearer()
}

var (
	reLookback    = regexp.MustCompile(`(?m)^let lookback\s*=.*$`)
	reWindowEnd   = regexp.MustCompile(`(?m)^let windowEnd\s*=.*$`)
	reWindowStart = regexp.MustCompile(`(?m)^let windowStart\s*=.*$`)
)

// SetWindow replaces the lines "let lookback = ...;", "let windowEnd = ...;"
// and "let windowStart = ...;" of a query like rules/kql/reconcile-export.kql
// so the query covers [From, To). Each line must occur exactly once.
func SetWindow(query string, w connector.Window) (string, error) {
	span := w.To.Sub(w.From)
	lines := map[string]struct {
		re  *regexp.Regexp
		val string
	}{
		"lookback":    {reLookback, "let lookback = " + timespan(span) + ";"},
		"windowEnd":   {reWindowEnd, "let windowEnd = " + datetime(w.To) + ";"},
		"windowStart": {reWindowStart, "let windowStart = " + datetime(w.From) + ";"},
	}
	for _, name := range []string{"lookback", "windowEnd", "windowStart"} {
		l := lines[name]
		if n := len(l.re.FindAllStringIndex(query, -1)); n != 1 {
			return "", fmt.Errorf("the query has %d lines starting \"let %s =\"; it must have exactly one, because the connector sets the time range through the lines \"let lookback = ...;\", \"let windowEnd = ...;\" and \"let windowStart = ...;\" (see rules/kql/reconcile-export.kql)", n, name)
		}
		query = l.re.ReplaceAllLiteralString(query, l.val)
	}
	return query, nil
}

func datetime(t time.Time) string {
	return "datetime(" + t.UTC().Format("2006-01-02T15:04:05.000Z") + ")"
}

func timespan(d time.Duration) string {
	if d%time.Second == 0 {
		return strconv.FormatInt(int64(d/time.Second), 10) + "s"
	}
	return strconv.FormatInt(d.Milliseconds(), 10) + "ms"
}

// Fingerprint is the query, so a changed query file or a new shipped query
// starts the checkpoint over.
func (s *source) Fingerprint() string { return s.query + "\npage_limit " + strconv.Itoa(s.pageLimit) }

// Pull pulls the window slice by slice.
func (s *source) Pull(ctx context.Context, w connector.Window, sink connector.Sink) error {
	sl := &connector.Slicer{Step: s.slice, MinSpan: time.Second, Query: s.page}
	if err := sl.Pull(ctx, w, sink); err != nil {
		return fmt.Errorf("%s: %w", s.env.Name, err)
	}
	return nil
}

// page runs the query for one slice.
func (s *source) page(ctx context.Context, w connector.Window) (connector.Page, error) {
	q, err := SetWindow(s.query, w)
	if err != nil {
		return connector.Page{}, err
	}
	q = strings.TrimRight(q, " \t\r\n;") + "\n| take " + strconv.Itoa(s.pageLimit+1) + "\n"
	body, err := json.Marshal(map[string]string{"Query": q})
	if err != nil {
		return connector.Page{}, err
	}
	resp, err := s.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: s.endpoint, Auth: s.auth, Body: body, Idempotent: true,
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
	})
	if err != nil {
		return connector.Page{}, fmt.Errorf("advanced hunting query for %s: %w", w, err)
	}
	var shape struct {
		Results []json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(resp.Body, &shape); err != nil {
		return connector.Page{}, fmt.Errorf("advanced hunting response for %s: not the {\"schema\": [...], \"results\": [...]} JSON of runHuntingQuery: %v", w, err)
	}
	var events []telemetry.ProcessEvent
	if err := tdefender.Read(bytes.NewReader(resp.Body), connector.Collect(&events)); err != nil {
		return connector.Page{}, fmt.Errorf("advanced hunting response for %s: %w", w, err)
	}
	if len(shape.Results) > s.pageLimit {
		return connector.Page{Events: events, Full: true}, nil
	}
	return connector.Page{Events: events}, nil
}
