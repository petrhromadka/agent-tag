package defender

// Target "defender-detections": deploys the verdict rules of
// rules/kql/verdicts/*.externaldata.kql as Microsoft Defender XDR custom
// detection rules through the Microsoft Graph security API.
//
//	GET   https://graph.microsoft.com/v1.0/security/rules/detectionRules
//	POST  https://graph.microsoft.com/v1.0/security/rules/detectionRules
//	PATCH https://graph.microsoft.com/v1.0/security/rules/detectionRules/{id}
//
// What the API looks like (read 2026-12-04, Microsoft Graph v1.0; the API is
// generally available in v1.0 now and exists in the global cloud only, not
// in the US Government and China clouds):
//
//   - Permission: application CustomDetection.ReadWrite.All to create and
//     update, CustomDetection.Read.All is enough to list. Delegated use needs
//     a Defender XDR unified RBAC role with "Detection tuning (Manage)", or
//     Security Administrator.
//   - A rule has id (client-provided, required), displayName, description,
//     status (enabled, disabled, autoDisabled), queryCondition.queryText,
//     schedule.frequency (an ISO 8601 duration such as PT1H, PT3H, PT12H or
//     P1D) and detectionAction.alertTemplate (title, description, severity
//     informational|low|medium|high, recommendedActions, tactics,
//     entityMappings, customDetails). There is no "category" or
//     "impactedAssets" member in v1.0: the assets of an alert come from
//     alertTemplate.entityMappings, here the host (DeviceId, DeviceName).
//   - The documentation does not say how the service normalizes the query
//     text it stores. The comparison below ignores line ends and leading or
//     trailing blanks; a service that rewrites the text more than that makes
//     every run PATCH the rule (harmless, and logged).
//
// The target matches existing rules by displayName ("agent-tag: <rule>"),
// creates a missing rule, updates a rule only when its query text, schedule
// or enabled state differs (a rule the service turned to autoDisabled counts
// as different when it should be enabled), and never deletes anything. Rules
// of other names are never touched. The verdict rows of a push are not used:
// the target deploys content, so a run in which nothing changed costs one
// list request.
//
// The lookup URL is part of the stored query text, so anybody who may read
// the rules can read it: use a read-only SAS URL with the shortest lifetime
// you can renew, scoped to the one blob.
//
// Only rules written as custom detections are deployed (claim-invalid,
// agent-not-verified, llm-egress); the owner and inventory queries are
// hunting queries, not detections.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/rules"
)

// placeholderURL is the lookup URL the shipped rules carry.
const placeholderURL = "https://REPLACE-ME.example.com/agent-tag/lookup.csv"

// DisplayPrefix starts the displayName of every rule the target creates.
const DisplayPrefix = "agent-tag: "

type ruleInfo struct {
	title, description, severity, recommended string
}

// detections lists the verdict rules that are custom detection rules.
var detections = map[string]ruleInfo{
	"claim-invalid": {
		"Agent launch with an invalid agent-tag claim",
		"A process carries an agent-tag launch claim that failed verification (forged launcher, unknown or revoked tag, bad signature, or a real tag used where it is not bound to run). Raised from the reconciler's verdicts.",
		"high",
		"Find the device and account in the alert, check the Reason column of the rule's results, and ask the owner named by the tag whether the launch was theirs.",
	},
	"agent-not-verified": {
		"AI agent process without a verified launch",
		"A catalog AI agent process has no verified agent-tag launch or attach lineage (untagged, claim invalid, or unknown to the last reconcile run). Raised from the reconciler's verdicts.",
		"medium",
		"Identify who started the agent and with which tool, then have it started through 'agent-tag run' or attach it with 'agent-tag attach'.",
	},
	"llm-egress": {
		"Process talks to a model API without a verified launch",
		"A process connected to a model API address without a verified agent-tag launch. A heuristic for custom and unknown agents; expect some noise.",
		"low",
		"Check the initiating process and the account; add legitimate tools to the rule's allow list.",
	},
}

type detectionsConfig struct {
	TenantID     string              `json:"tenant_id"`
	ClientID     string              `json:"client_id"`
	ClientSecret connector.SecretRef `json:"client_secret"`
	LookupURL    connector.SecretRef `json:"lookup_url"`
	Rules        []string            `json:"rules"`
	Schedule     string              `json:"schedule"`
	Enabled      *bool               `json:"enabled"`
	GraphURL     string              `json:"graph_url"`
	LoginURL     string              `json:"login_url"`
	TLS          connector.TLS       `json:"tls"`
}

type wantRule struct {
	name, displayName, id, query string
	info                         ruleInfo
}

type detectionsTarget struct {
	env      *connector.Env
	client   *connector.Client
	auth     connector.Auth
	base     string // .../v1.0/security/rules/detectionRules
	graph    string
	schedule string
	enabled  bool
	rules    []wantRule
}

// NewDetectionsTarget builds the "defender-detections" target.
func NewDetectionsTarget(raw json.RawMessage, env *connector.Env) (connector.Target, error) {
	var cfg detectionsConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	if err := CheckApp(env, cfg.TenantID, cfg.ClientID); err != nil {
		return nil, err
	}
	t := &detectionsTarget{env: env, schedule: cfg.Schedule, enabled: cfg.Enabled == nil || *cfg.Enabled}
	if t.schedule == "" {
		t.schedule = "PT1H"
	}
	if !strings.HasPrefix(t.schedule, "P") || len(t.schedule) < 3 {
		return nil, fmt.Errorf("%s: schedule %q: want an ISO 8601 duration such as PT1H, PT3H, PT12H or P1D", env.Name, cfg.Schedule)
	}
	names := cfg.Rules
	if len(names) == 0 {
		names = []string{"claim-invalid", "agent-not-verified"}
	}
	lookup, err := env.Secret(cfg.LookupURL, "lookup_url")
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(lookup.Reveal()); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("%s: lookup_url: want an https URL", env.Name)
	}
	seen := map[string]bool{}
	for _, n := range names {
		info, ok := detections[n]
		if !ok {
			return nil, fmt.Errorf("%s: rules: %q is not a custom detection rule of agent-tag (rules: claim-invalid, agent-not-verified, llm-egress)", env.Name, n)
		}
		if seen[n] {
			return nil, fmt.Errorf("%s: rules: %q twice", env.Name, n)
		}
		seen[n] = true
		src := string(rules.File("kql/verdicts/" + n + ".externaldata.kql"))
		if !strings.Contains(src, placeholderURL) {
			return nil, fmt.Errorf("%s: rule %s: the shipped file has no lookup URL placeholder to replace", env.Name, n)
		}
		t.rules = append(t.rules, wantRule{
			name: n, displayName: DisplayPrefix + n, id: "agent-tag-" + n, info: info,
			query: strings.ReplaceAll(src, placeholderURL, lookup.Reveal()),
		})
	}
	secret, err := env.Secret(cfg.ClientSecret, "client_secret")
	if err != nil {
		return nil, err
	}
	graph, login, err := Endpoints(env, cfg.GraphURL, cfg.LoginURL)
	if err != nil {
		return nil, err
	}
	if t.client, err = env.Client(cfg.TLS); err != nil {
		return nil, err
	}
	t.graph = graph
	t.auth = NewAuth(t.client, login, cfg.TenantID, cfg.ClientID, secret, graph)
	t.base = graph + "/v1.0/security/rules/detectionRules"
	return t, nil
}

type remoteRule struct {
	ID             string `json:"id"`
	DisplayName    string `json:"displayName"`
	Status         string `json:"status"`
	QueryCondition struct {
		QueryText string `json:"queryText"`
	} `json:"queryCondition"`
	Schedule struct {
		Frequency string `json:"frequency"`
	} `json:"schedule"`
}

func normQuery(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimSpace(s)
}

// Push makes the rules exist and match; v is not used.
func (t *detectionsTarget) Push(ctx context.Context, _ *connector.Verdicts) error {
	existing, err := t.list(ctx)
	if err != nil {
		return err
	}
	var failed []string
	created, updated, same := 0, 0, 0
	for _, w := range t.rules {
		cur, found := existing[w.displayName]
		var err error
		switch {
		case !found:
			err = t.create(ctx, w)
			created++
		case t.differs(cur, w):
			err = t.update(ctx, cur.ID, w)
			updated++
		default:
			same++
		}
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", w.displayName, err))
		}
	}
	t.env.Log("custom detections: %d created, %d updated, %d unchanged, %d failed", created, updated, same, len(failed))
	if len(failed) > 0 {
		return fmt.Errorf("%s: %d of %d custom detection rules failed:\n  %s", t.env.Name, len(failed), len(t.rules), strings.Join(failed, "\n  "))
	}
	return nil
}

func (t *detectionsTarget) differs(cur remoteRule, w wantRule) bool {
	return normQuery(cur.QueryCondition.QueryText) != normQuery(w.query) ||
		cur.Schedule.Frequency != t.schedule ||
		(cur.Status == "enabled") != t.enabled
}

func (t *detectionsTarget) status() string {
	if t.enabled {
		return "enabled"
	}
	return "disabled"
}

// list reads every rule, following @odata.nextLink, and indexes them by
// displayName.
func (t *detectionsTarget) list(ctx context.Context) (map[string]remoteRule, error) {
	out := map[string]remoteRule{}
	next := t.base
	for pages := 0; next != ""; pages++ {
		if pages >= 1000 {
			return nil, fmt.Errorf("%s: list custom detection rules: more than 1000 pages", t.env.Name)
		}
		resp, err := t.client.Do(ctx, &connector.Request{
			Method: http.MethodGet, URL: next, Auth: t.auth,
			Header: http.Header{"Accept": {"application/json"}},
		})
		if err != nil {
			return nil, fmt.Errorf("%s: list custom detection rules: %w", t.env.Name, err)
		}
		var page struct {
			Value []remoteRule `json:"value"`
			Next  string       `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(resp.Body, &page); err != nil {
			return nil, fmt.Errorf("%s: list custom detection rules: unexpected response: %v", t.env.Name, err)
		}
		for _, r := range page.Value {
			if _, dup := out[r.DisplayName]; !dup {
				out[r.DisplayName] = r
			}
		}
		next = page.Next
		// Never send the token anywhere but the Graph endpoint.
		if next != "" && !strings.HasPrefix(next, t.graph+"/") {
			return nil, fmt.Errorf("%s: list custom detection rules: the nextLink points outside %s", t.env.Name, connector.SafeURL(t.graph))
		}
	}
	return out, nil
}

func (t *detectionsTarget) create(ctx context.Context, w wantRule) error {
	body := map[string]any{
		"id":          w.id,
		"displayName": w.displayName,
		"description": w.info.description,
		"status":      t.status(),
		"queryCondition": map[string]any{
			"queryText": w.query,
		},
		"schedule": map[string]any{"frequency": t.schedule},
		"detectionAction": map[string]any{
			"alertTemplate": map[string]any{
				"title":              w.info.title,
				"description":        w.info.description,
				"severity":           w.info.severity,
				"recommendedActions": w.info.recommended,
				"entityMappings": map[string]any{
					"hosts": []map[string]any{{"deviceIdColumn": "DeviceId", "nameColumn": "DeviceName"}},
				},
			},
		},
	}
	return t.send(ctx, http.MethodPost, t.base, body, "create")
}

func (t *detectionsTarget) update(ctx context.Context, id string, w wantRule) error {
	body := map[string]any{
		"status":         t.status(),
		"queryCondition": map[string]any{"queryText": w.query},
		"schedule":       map[string]any{"frequency": t.schedule},
	}
	return t.send(ctx, http.MethodPatch, t.base+"/"+url.PathEscape(id), body, "update")
}

func (t *detectionsTarget) send(ctx context.Context, method, u string, body any, what string) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	if _, err := t.client.Do(ctx, &connector.Request{
		Method: method, URL: u, Auth: t.auth, Body: b,
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
	}); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}
