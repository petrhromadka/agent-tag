package gateway

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

func scopeDoc(t *testing.T, doc string) *tag.ToolScope {
	t.Helper()
	var s tag.ToolScope
	if err := json.Unmarshal([]byte(doc), &s); err != nil || s.Validate() != nil {
		t.Fatalf("%s: %v", doc, err)
	}
	return &s
}

// The hosts and mcp_servers of a tool scope are mapped onto the route of a request: the host of its
// upstream, and the server a /mcp/<server>/ route names. In require mode a request outside is
// refused with the reason tool-scope; in observe mode it is logged as denied and goes on.
func TestScopeRoutes(t *testing.T) {
	anthropic, err := ParseRoute("/anthropic/=https://api.anthropic.com")
	if err != nil {
		t.Fatal(err)
	}
	openai, _ := ParseRoute("/openai/=https://api.openai.com")
	mcpDocs, _ := ParseRoute("/mcp/docs/=https://docs.example.com/mcp")
	mcpProd, _ := ParseRoute("/mcp/prod-db/=https://db.example.com/mcp")
	tagScope := scopeDoc(t, `{"hosts":{"allow":["api.anthropic.com","*.example.com"]},"mcp_servers":{"deny":["prod-*"]}}`)
	receiptScope := scopeDoc(t, `{"hosts":{"allow":["api.anthropic.com"]}}`)
	ok := Result{Verdict: VerdictVerified, Scopes: []ScopeRef{{By: "tag", Scope: tagScope}}}
	under := Result{Verdict: VerdictVerified, Scopes: []ScopeRef{{By: "tag", Scope: tagScope}, {By: "receipt agr_x", Scope: receiptScope}}}
	for _, c := range []struct {
		name    string
		res     Result
		route   Route
		path    string
		matcher string // "" is allowed
		by      string
	}{
		{"an allowed host", ok, anthropic, "/anthropic/v1/messages", "", ""},
		{"a host outside the allow list", ok, openai, "/openai/v1/responses", "hosts.allow", "tag"},
		{"an allowed MCP server", ok, mcpDocs, "/mcp/docs/search", "", ""},
		{"a denied MCP server", ok, mcpProd, "/mcp/prod-db/query", "mcp_servers.deny", "tag"},
		{"a receipt narrows the hosts", under, mcpDocs, "/mcp/docs/search", "hosts.allow", "receipt agr_x"},
		{"no scope restricts nothing", Result{Verdict: VerdictVerified}, openai, "/openai/v1/responses", "", ""},
		{"an unverified request is not judged", Result{Verdict: VerdictUntagged, Scopes: ok.Scopes}, openai, "/openai/v1/responses", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, require := range []bool{true, false} {
				b := &base{require: require}
				rec := &LogRecord{}
				d := b.applyScope(rec, c.res, &c.route, c.path)
				switch {
				case c.matcher == "" && (d != nil || rec.ScopeRoute == ScopeRouteDeny):
					t.Errorf("require=%v: refused: %+v %+v", require, d, rec)
				case c.matcher != "" && rec.ScopeRoute != ScopeRouteDeny || rec.ScopeMatcher != c.matcher && c.matcher != "" || rec.ScopeBy != c.by:
					t.Errorf("require=%v: record %+v, want a deny by %s %s", require, rec, c.by, c.matcher)
				case c.matcher != "" && require && (d == nil || d.Status != http.StatusForbidden || d.Reason != DenyToolScope || d.Rule != c.matcher):
					t.Errorf("require mode: refusal %+v", d)
				case c.matcher != "" && !require && d != nil:
					t.Errorf("observe mode refused: %+v", d)
				}
			}
		})
	}
	// The ext_authz endpoint does not know the upstream: only the MCP server of the path is judged.
	b := &base{require: true}
	rec := &LogRecord{}
	if d := b.applyScope(rec, ok, nil, "/openai/v1/responses"); d != nil || rec.ScopeRoute == ScopeRouteDeny {
		t.Errorf("a host cannot be judged without a route: %+v %+v", d, rec)
	}
	if d := b.applyScope(rec, ok, nil, "/mcp/prod-db/query"); d == nil || rec.ScopeMatcher != "mcp_servers.deny" {
		t.Errorf("an MCP server of the path: %+v %+v", d, rec)
	}
	// The summary counts what an observe-mode gateway would have refused.
	agg := NewAggregator()
	agg.Add(LogRecord{Decision: DecisionForwarded, ScopeRoute: ScopeRouteDeny, ScopeMatcher: "hosts.allow"})
	agg.Add(LogRecord{Decision: DecisionRejected, DenyReason: DenyToolScope, DenyRule: "mcp_servers.deny"})
	got := map[string][2]int64{}
	for _, d := range agg.Summary().Denials {
		got[d.Reason+" "+d.Rule] = [2]int64{int64(d.Refused), int64(d.Observed)}
	}
	if got["tool-scope hosts.allow"] != [2]int64{0, 1} || got["tool-scope mcp_servers.deny"] != [2]int64{1, 0} {
		t.Errorf("denials %v", got)
	}
}
