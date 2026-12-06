package defender

// The inventory source ("defender-agentsinfo"): pulls Defender's inventory of
// local AI agents, the AgentsInfo table with Platform "LocalAgents", for
// 'agent-tag reconcile --from', where reconcile joins it with the verdicts
// (findings inventoried-untagged, tagged-not-inventoried and auto-approve).
//
// It sends the query rules/kql/agentsinfo-export.kql (or the file of the
// query_file option) to the same Microsoft Graph endpoint as the process
// source, with the same app registration, client credentials grant and
// permission (ThreatHunting.Read.All):
//
//	POST https://graph.microsoft.com/v1.0/security/runHuntingQuery
//	{"Query": "..."}
//
// The response {"schema": [...], "results": [...]} is read by
// internal/telemetry/agentsinfo.
//
// What the API does and does not do (read 2026-12-06): see the notes of
// defender.go. The API has no cursor and returns at most 100,000 rows, so a
// tenant with more profiles than page_limit is read in parts: the query keeps
// the agents whose hash of AgentId modulo partCount equals partIndex, the
// connector starts with one part and, whenever a part comes back with more
// than page_limit rows, reads it again as two parts (twice the partCount:
// partIndex and partIndex plus the old partCount), down to 1024 parts. Every
// agent is in exactly one part, so the parts add up to the inventory.
//
// An inventory is a snapshot: the query reads the newest record of each
// profile within lookback (at most 30 days, the retention of advanced hunting
// data), nothing is checkpointed, and every run asks again. When a part fails
// the pull fails, and the caller must not push verdicts that rest on a partial
// inventory.
//
// The connector is contract-tested against httptest servers replaying the
// documented response shapes; it has not been tested against a live tenant.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/agentsinfo"
	"github.com/petrhromadka/agent-tag/rules"
)

// Defaults of the inventory source.
const (
	// InventoryType is the "type" of the source in the configuration file.
	InventoryType = "defender-agentsinfo"
	// DefaultInventoryLookback is how far back the newest record of a profile
	// is looked for; it is also the longest Defender keeps hunting data.
	DefaultInventoryLookback = 30 * 24 * time.Hour
	// maxShards bounds the splitting of a part that does not fit a response.
	maxShards      = 1024
	inventoryQuery = "kql/agentsinfo-export.kql"
)

type inventoryConfig struct {
	TenantID     string              `json:"tenant_id"`
	ClientID     string              `json:"client_id"`
	ClientSecret connector.SecretRef `json:"client_secret"`
	QueryFile    string              `json:"query_file"`
	Lookback     string              `json:"lookback"`
	PageLimit    int                 `json:"page_limit"`
	GraphURL     string              `json:"graph_url"`
	LoginURL     string              `json:"login_url"`
	TLS          connector.TLS       `json:"tls"`
}

type inventorySource struct {
	env       *connector.Env
	client    *connector.Client
	auth      connector.Auth
	endpoint  string
	query     string
	pageLimit int
}

// NewInventorySource builds the "defender-agentsinfo" source.
func NewInventorySource(raw json.RawMessage, env *connector.Env) (connector.InventorySource, error) {
	var cfg inventoryConfig
	if err := connector.Decode(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", env.Name, err)
	}
	if err := CheckApp(env, cfg.TenantID, cfg.ClientID); err != nil {
		return nil, err
	}
	lookback := DefaultInventoryLookback
	if cfg.Lookback != "" {
		d, err := parseLookback(cfg.Lookback)
		if err != nil || d < time.Hour || d > DefaultInventoryLookback {
			return nil, fmt.Errorf("%s: lookback %q: want a duration of 1h to 30d such as \"30d\" (Defender keeps 30 days of advanced hunting data)", env.Name, cfg.Lookback)
		}
		lookback = d
	}
	s := &inventorySource{env: env, pageLimit: cfg.PageLimit}
	if s.pageLimit == 0 {
		s.pageLimit = DefaultPageLimit
	}
	if s.pageLimit < 1 || s.pageLimit > maxPageLimit {
		return nil, fmt.Errorf("%s: page_limit %d: want 1 to %d (the API returns at most 100000 rows)", env.Name, s.pageLimit, maxPageLimit)
	}
	q := rules.File(inventoryQuery)
	if cfg.QueryFile != "" {
		b, err := os.ReadFile(env.Path(cfg.QueryFile))
		if err != nil {
			return nil, fmt.Errorf("%s: query_file: %w", env.Name, err)
		}
		q = b
	}
	// The lookback is part of the query the connector sends.
	var err error
	if s.query, err = SetInventoryRange(string(q), lookback, 1, 0); err != nil {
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

// parseLookback reads a duration of Go's syntax or a number of days ("30d").
func parseLookback(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days <= 0 {
			return 0, errors.New("not a number of days")
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

var (
	reInvShards = regexp.MustCompile(`(?m)^let partCount\s*=.*$`)
	reInvShard  = regexp.MustCompile(`(?m)^let partIndex\s*=.*$`)
)

// SetInventoryRange replaces the lines "let lookback = ...;", "let partCount =
// ...;" and "let partIndex = ...;" of a query like rules/kql/agentsinfo-export.kql
// so the query reads the profiles recorded within lookback whose hash of
// AgentId modulo partCount is partIndex. Each line must occur exactly once.
func SetInventoryRange(query string, lookback time.Duration, shards, shard int) (string, error) {
	lines := []struct {
		name string
		re   *regexp.Regexp
		val  string
	}{
		{"lookback", reLookback, "let lookback = " + timespan(lookback) + ";"},
		{"partCount", reInvShards, "let partCount = " + strconv.Itoa(shards) + ";"},
		{"partIndex", reInvShard, "let partIndex = " + strconv.Itoa(shard) + ";"},
	}
	for _, l := range lines {
		if n := len(l.re.FindAllStringIndex(query, -1)); n != 1 {
			return "", fmt.Errorf("the query has %d lines starting \"let %s =\"; it must have exactly one, because the connector sets the range through the lines \"let lookback = ...;\", \"let partCount = ...;\" and \"let partIndex = ...;\" (see rules/kql/agentsinfo-export.kql)", n, l.name)
		}
		query = l.re.ReplaceAllLiteralString(query, l.val)
	}
	return query, nil
}

// PullInventory reads every part of the inventory.
func (s *inventorySource) PullInventory(ctx context.Context, emit func(telemetry.InventoryAgent) error) error {
	if err := s.part(ctx, 1, 0, emit); err != nil {
		return fmt.Errorf("%s: %w", s.env.Name, err)
	}
	return nil
}

// part reads the agents of one part, or the two parts it splits into when it
// does not fit a response.
func (s *inventorySource) part(ctx context.Context, shards, shard int, emit func(telemetry.InventoryAgent) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var agents []telemetry.InventoryAgent
	full, err := s.page(ctx, shards, shard, &agents)
	if err != nil {
		return err
	}
	if full {
		if shards >= maxShards {
			return fmt.Errorf("part %d of %d of the inventory returns a full page of %d rows and cannot be split further: raise page_limit", shard, shards, len(agents))
		}
		if err := s.part(ctx, 2*shards, shard, emit); err != nil {
			return err
		}
		return s.part(ctx, 2*shards, shard+shards, emit)
	}
	for _, a := range agents {
		if err := emit(a); err != nil {
			return err
		}
	}
	return nil
}

// page runs the query for one part; full says the part may hold more rows
// than were returned.
func (s *inventorySource) page(ctx context.Context, shards, shard int, agents *[]telemetry.InventoryAgent) (full bool, err error) {
	q := setShard(s.query, shards, shard)
	q = strings.TrimRight(q, " \t\r\n;") + "\n| take " + strconv.Itoa(s.pageLimit+1) + "\n"
	body, err := json.Marshal(map[string]string{"Query": q})
	if err != nil {
		return false, err
	}
	part := fmt.Sprintf("part %d of %d", shard, shards)
	resp, err := s.client.Do(ctx, &connector.Request{
		Method: http.MethodPost, URL: s.endpoint, Auth: s.auth, Body: body, Idempotent: true,
		Header: http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}},
	})
	if err != nil {
		return false, fmt.Errorf("advanced hunting query for the inventory (%s): %w", part, err)
	}
	var shape struct {
		Results []json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(resp.Body, &shape); err != nil {
		return false, fmt.Errorf("advanced hunting response for the inventory (%s): not the {\"schema\": [...], \"results\": [...]} JSON of runHuntingQuery: %w", part, err)
	}
	collect := func(a telemetry.InventoryAgent) error { *agents = append(*agents, a); return nil }
	if err := agentsinfo.Read(bytes.NewReader(resp.Body), collect); err != nil {
		return false, fmt.Errorf("advanced hunting response for the inventory (%s): %w", part, err)
	}
	return len(shape.Results) > s.pageLimit, nil
}

// setShard sets the part in a query that SetInventoryRange prepared.
func setShard(query string, shards, shard int) string {
	query = reInvShards.ReplaceAllLiteralString(query, "let partCount = "+strconv.Itoa(shards)+";")
	return reInvShard.ReplaceAllLiteralString(query, "let partIndex = "+strconv.Itoa(shard)+";")
}
