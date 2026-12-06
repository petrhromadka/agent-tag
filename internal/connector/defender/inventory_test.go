package defender_test

// Contract tests of the inventory source ("defender-agentsinfo") against an
// httptest server that replays runHuntingQuery
// (https://learn.microsoft.com/en-us/graph/api/security-security-runhuntingquery)
// with the flat columns of rules/kql/agentsinfo-export.kql. The API has no
// cursor: the source reads the inventory in parts (a hash of AgentId modulo
// shards) and splits a part whose page came back full. The tenant, the app
// registration and every secret are made up.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/defender"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

var (
	reShards = regexp.MustCompile(`let partCount = (\d+);`)
	reShard  = regexp.MustCompile(`let partIndex = (\d+);`)
	reLook   = regexp.MustCompile(`let lookback = (\w+);`)
)

// part returns the part a query asks for.
func part(t *testing.T, q string) (shards, shard int) {
	t.Helper()
	a, b := reShards.FindStringSubmatch(q), reShard.FindStringSubmatch(q)
	if a == nil || b == nil {
		t.Fatalf("query without a part:\n%s", q)
	}
	shards, _ = strconv.Atoi(a[1])
	shard, _ = strconv.Atoi(b[1])
	return shards, shard
}

// profileRows writes n rows of the export query's result, with agent ids
// prefix-0 to prefix-(n-1).
func profileRows(prefix string, n int) []map[string]any {
	var rows []map[string]any
	for i := range n {
		rows = append(rows, map[string]any{
			"Timestamp": "2026-12-01T09:00:00Z", "AgentId": fmt.Sprintf("%s-%d", prefix, i), "AgentName": "Claude Code",
			"Platform": "LocalAgents", "Version": "2.1.0", "LifecycleStatus": "Active", "Vendor": "Anthropic",
			"DeviceName": fmt.Sprintf("host-%s-%d.example.com", prefix, i), "AccountName": "builder", "AccountDomain": "EXAMPLE",
			"AccountSid": "S-1-5-21-1000-1000-1000-1001", "RelatedProcess": "claude.exe", "TrustedProcess": "true", "AutoApprove": "false",
			"McpServers": `[{"name":"github","type":"http","endpoint":"https://mcp.example.com/"}]`, "LocalMcps": "",
		})
	}
	return rows
}

func writeRows(w http.ResponseWriter, rows []map[string]any) {
	b, _ := json.Marshal(map[string]any{"schema": []map[string]string{{"name": "AgentId", "type": "String"}}, "results": rows})
	_, _ = w.Write(b)
}

func pullInventory(t *testing.T, f *fake, extra map[string]any) ([]telemetry.InventoryAgent, error) {
	t.Helper()
	env, _ := connectortest.Env(t, "defender-agents")
	src, err := defender.NewInventorySource(f.config(extra), env)
	if err != nil {
		t.Fatal(err)
	}
	var got []telemetry.InventoryAgent
	err = src.PullInventory(t.Context(), func(a telemetry.InventoryAgent) error { got = append(got, a); return nil })
	return got, err
}

// A paged response: with page_limit 2 the source asks for three rows, and a
// part that comes back with three is read again as two parts. Every agent
// arrives once.
func TestInventoryPages(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		shards, shard := part(t, q)
		switch {
		case shards == 1: // everything: more than a page
			writeRows(w, profileRows("full", 3))
		case shards == 2 && shard == 0: // fits
			writeRows(w, profileRows("a", 2))
		case shards == 2 && shard == 1: // still more than a page
			writeRows(w, profileRows("full", 3))
		case shards == 4 && shard == 1:
			writeRows(w, profileRows("b", 1))
		case shards == 4 && shard == 3:
			writeRows(w, profileRows("c", 2))
		default:
			t.Errorf("unexpected part %d of %d", shard, shards)
			writeRows(w, nil)
		}
	})
	got, err := pullInventory(t, f, map[string]any{"page_limit": 2})
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, a := range got {
		ids = append(ids, a.ID)
	}
	sort.Strings(ids)
	if want := "a-0 a-1 b-0 c-0 c-1"; strings.Join(ids, " ") != want {
		t.Errorf("agents %v, want %s", ids, want)
	}
	var asked []string
	for _, q := range h.queries {
		shards, shard := part(t, q)
		asked = append(asked, fmt.Sprintf("%d/%d", shard, shards))
		if !strings.HasSuffix(strings.TrimSpace(q), "| take 3") {
			t.Errorf("page_limit 2 should ask for 3 rows:\n%s", q)
		}
		if m := reLook.FindStringSubmatch(q); m == nil || m[1] != "2592000s" {
			t.Errorf("the lookback is not 30 days: %v", m)
		}
	}
	if want := "0/1 0/2 1/2 1/4 3/4"; strings.Join(asked, " ") != want {
		t.Errorf("parts asked: %s, want %s", strings.Join(asked, " "), want)
	}
	if a := got[0]; a.Name != "Claude Code" || a.Account.Name != `EXAMPLE\builder` || len(a.MCPServers) != 1 || a.MCPServers[0] != "github" || a.AutoApprove == nil || *a.AutoApprove {
		t.Errorf("a profile reads as %+v", a)
	}
}

// The first part fits: one query, the whole inventory, no splitting.
func TestInventorySinglePart(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) { writeRows(w, profileRows("x", 4)) })
	got, err := pullInventory(t, f, nil)
	if err != nil || len(got) != 4 || h.count() != 1 {
		t.Fatalf("%d agents, %d queries, %v: want 4 agents in one query", len(got), h.count(), err)
	}
	if !strings.Contains(h.queries[0], "| take 10001") {
		t.Errorf("the default page limit is 10000:\n%s", h.queries[0])
	}
}

// A part that fails fails the pull and names the connector, and the error holds no secret.
func TestInventoryPartFails(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		if shards, shard := part(t, q); shards == 2 && shard == 1 {
			http.Error(w, `{"error":{"code":"InternalServerError","message":"boom `+appSecret+`"}}`, http.StatusInternalServerError)
			return
		}
		if shards, _ := part(t, q); shards == 1 {
			writeRows(w, profileRows("full", 3))
			return
		}
		writeRows(w, profileRows("a", 1))
	})
	_, err := pullInventory(t, f, map[string]any{"page_limit": 2})
	if err == nil {
		t.Fatal("no error")
	}
	for _, s := range []string{appSecret, "token-1"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error holds a secret: %v", err)
		}
	}
	if !strings.Contains(err.Error(), "defender-agents") || !strings.Contains(err.Error(), "500") || !strings.Contains(err.Error(), "part 1 of 2") {
		t.Errorf("error does not name the connector, the part and the status: %v", err)
	}
}

// A response that is not runHuntingQuery's, or not AgentsInfo rows, is an
// error that says what was expected.
func TestInventoryBadResponse(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) {
		_, _ = w.Write([]byte(`{"schema":[],"results":[{"DeviceName":"h","ProcessId":"1"}]}`))
	})
	_, err := pullInventory(t, f, nil)
	if err == nil || !strings.Contains(err.Error(), "AgentName") {
		t.Fatalf("want a message about the missing agent name, got %v", err)
	}
}

func TestInventoryConfig(t *testing.T) {
	f := newFake(t)
	env, _ := connectortest.Env(t, "defender-agents")
	if err := os.WriteFile(filepath.Join(env.Dir, "q.kql"), []byte("let lookback = 1d;\nAgentsInfo | take 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		extra map[string]any
		want  string
	}{
		{"query file without the part lines", map[string]any{"query_file": "q.kql"}, "let partCount"},
		{"lookback longer than the retention", map[string]any{"lookback": "45d"}, "1h to 30d"},
		{"lookback that is no duration", map[string]any{"lookback": "forever"}, "1h to 30d"},
		{"page limit over the API's", map[string]any{"page_limit": 100000}, "page_limit"},
		{"unknown option", map[string]any{"slice": "6h"}, "slice"},
	} {
		_, err := defender.NewInventorySource(f.config(tc.extra), env)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: want an error with %q, got %v", tc.name, tc.want, err)
		}
	}
	if _, err := defender.NewInventorySource(f.config(map[string]any{"lookback": "7d"}), env); err != nil {
		t.Errorf("lookback 7d: %v", err)
	}
}

// The connector configuration builds the source from its type, and the
// runner pulls it next to nothing else.
func TestInventoryRunner(t *testing.T) {
	f := newFake(t)
	h := &hunting{}
	h.serve(f, func(n int, q string, w http.ResponseWriter) { writeRows(w, profileRows("r", 2)) })
	raw := f.config(map[string]any{"type": defender.InventoryType})
	env, _ := connectortest.Env(t, "defender-agents")
	inv, err := defender.NewInventorySource(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	r := &connector.Runner{Inventories: []connector.NamedSource{{Name: "defender-agents", Type: defender.InventoryType, Inventory: inv}}}
	res := r.PullInventories(t.Context())
	if len(res) != 1 || res[0].Err != nil || len(res[0].Agents) != 2 {
		t.Fatalf("results %+v", res)
	}
}
