package gateway

import (
	"strings"
	"testing"
)

func TestMetricsQuotaTokensDenialsAndIdentity(t *testing.T) {
	m := NewMetrics("1.2.3", "require")
	// A request whose response was read: tokens by owner and direction.
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionForwarded,
		Quota: QuotaOK, Usage: UsageRead, TokensIn: 150, TokensOut: 80, UpstreamIdentity: "header,body"})
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionForwarded,
		Quota: QuotaOK, Usage: UsageRead, TokensIn: 10, TokensOut: 5, UpstreamIdentity: "header"})
	// A stream whose usage could not be read.
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/openai/", Decision: DecisionForwarded, Quota: QuotaOK, Usage: UsageUnknown})
	// Two refusals by quota rules, and one that observe mode only logged.
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionRejected, Status: 429,
		Quota: QuotaExceeded, QuotaRule: "burst", QuotaLimit: QuotaLimitRequests, DenyReason: DenyQuota, DenyRule: "burst"})
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionRejected, Status: 429,
		Quota: QuotaExceeded, QuotaRule: "daily", QuotaLimit: QuotaLimitTokens, DenyReason: DenyQuota, DenyRule: "daily"})
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionForwarded,
		Quota: QuotaExceeded, QuotaRule: "burst", QuotaLimit: QuotaLimitRequests})
	// Refusals of other kinds.
	m.Log(LogRecord{Verdict: VerdictUntagged, Decision: DecisionRejected, Status: 401, DenyReason: DenyUntagged})
	m.Log(LogRecord{Decision: DecisionError, Status: 404, DenyReason: DenyNoRoute})
	m.QuotaRulesLoaded(2)

	var sb strings.Builder
	if _, err := m.WriteTo(&sb); err != nil {
		t.Fatal(err)
	}
	out := sb.String()
	for _, want := range []string{
		`agent_tag_gateway_tokens_total{owner="Platform team",direction="input"} 160`,
		`agent_tag_gateway_tokens_total{owner="Platform team",direction="output"} 85`,
		`agent_tag_gateway_usage_unknown_total{route="/openai/"} 1`,
		`agent_tag_gateway_quota_denials_total{rule="burst",limit="requests",enforced="false"} 1`,
		`agent_tag_gateway_quota_denials_total{rule="burst",limit="requests",enforced="true"} 1`,
		`agent_tag_gateway_quota_denials_total{rule="daily",limit="tokens",enforced="true"} 1`,
		`agent_tag_gateway_denials_total{reason="quota-exceeded"} 2`,
		`agent_tag_gateway_denials_total{reason="untagged"} 1`,
		`agent_tag_gateway_denials_total{reason="no-route"} 1`,
		`agent_tag_gateway_upstream_identity_total{via="header"} 1`,
		`agent_tag_gateway_upstream_identity_total{via="header,body"} 1`,
		`agent_tag_gateway_quota_rules 2`,
		`# TYPE agent_tag_gateway_quota_denials_total counter`,
		`# TYPE agent_tag_gateway_tokens_total counter`,
		`# TYPE agent_tag_gateway_quota_rules gauge`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing line %s\n%s", want, out)
		}
	}
	// A series that never happened has a header and no samples.
	fresh := NewMetrics("v", "observe")
	sb.Reset()
	_, _ = fresh.WriteTo(&sb)
	if strings.Contains(sb.String(), "agent_tag_gateway_tokens_total{") || !strings.Contains(sb.String(), "agent_tag_gateway_quota_rules 0\n") {
		t.Errorf("an idle gateway:\n%s", sb.String())
	}
	// The exposition stays well formed with the new series.
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.HasPrefix(line, "#") && !sampleLine.MatchString(line) {
			t.Errorf("malformed sample line %q", line)
		}
	}
}
