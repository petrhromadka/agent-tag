package gateway

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

func yes() *bool { b := true; return &b }

func TestMetricsCountsAndFormat(t *testing.T) {
	m := NewMetrics("1.2.3", "require")
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionForwarded, DurationMS: 120, RequestBytes: 100, ResponseBytes: 400})
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionForwarded, DurationMS: 90000})
	m.Log(LogRecord{Verdict: VerdictOtherOwner, Mine: func() *bool { b := false; return &b }(), Owner: "Partner \"X\"\nCo", Route: "/openai/", Decision: DecisionForwarded, DurationMS: 5})
	// A failed proof names an owner in its claims, which the metrics must not use as a label.
	m.Log(LogRecord{Verdict: VerdictClaimInvalid, Reason: ReasonReplay, Owner: "attacker-chosen", Route: "/anthropic/", Decision: DecisionRejected})
	m.Log(LogRecord{Verdict: VerdictClaimInvalid, Reason: ReasonReplay, Route: "/anthropic/", Decision: DecisionRejected})
	m.Log(LogRecord{Verdict: VerdictClaimInvalid, Reason: ReasonExpired, Route: "/anthropic/", Decision: DecisionRejected})
	m.Log(LogRecord{Decision: DecisionError, Status: 404}) // refused before verification
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionRejected, Policy: PolicyDeny, PolicyRule: "no-contractors", PolicyReason: "x"})
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "Platform team", Route: "/anthropic/", Decision: DecisionForwarded, Policy: PolicyDeny, PolicyReason: "no allow rule"}) // observe mode
	m.InFlight(2)
	m.Reload("signal", true)
	m.Reload("timer", false)
	m.LogRotated()
	m.LogWriteError()
	m.TrustLoaded(true, time.Unix(1700000000, 0))
	m.PolicyLoaded(3, time.Unix(1700000100, 0))

	var sb strings.Builder
	n, err := m.WriteTo(&sb)
	if err != nil || n != int64(sb.Len()) {
		t.Fatalf("WriteTo: %d, %v (wrote %d)", n, err, sb.Len())
	}
	out := sb.String()
	for _, want := range []string{
		`agent_tag_gateway_info{version="1.2.3",mode="require"} 1`,
		`agent_tag_gateway_requests_total{verdict="verified",owner="Platform team",route="/anthropic/",decision="forwarded"} 3`,
		`agent_tag_gateway_requests_total{verdict="other-owner",owner="Partner \"X\"\nCo",route="/openai/",decision="forwarded"} 1`,
		`agent_tag_gateway_requests_total{verdict="claim-invalid",owner="",route="/anthropic/",decision="rejected"} 3`,
		`agent_tag_gateway_requests_total{verdict="none",owner="",route="",decision="error"} 1`,
		`agent_tag_gateway_verification_failures_total{reason="replay"} 2`,
		`agent_tag_gateway_verification_failures_total{reason="expired"} 1`,
		`agent_tag_gateway_policy_denials_total{rule="no-contractors",reason="deny-rule",enforced="true"} 1`,
		`agent_tag_gateway_policy_denials_total{rule="",reason="no-allow-rule",enforced="false"} 1`,
		`agent_tag_gateway_request_bytes_total 100`,
		`agent_tag_gateway_response_bytes_total 400`,
		`agent_tag_gateway_requests_in_flight 2`,
		`agent_tag_gateway_reloads_total{trigger="signal",result="ok"} 1`,
		`agent_tag_gateway_reloads_total{trigger="timer",result="error"} 1`,
		`agent_tag_gateway_trust_loaded 1`,
		`agent_tag_gateway_trust_last_success_timestamp_seconds 1700000000`,
		`agent_tag_gateway_policy_rules 3`,
		`agent_tag_gateway_policy_last_success_timestamp_seconds 1700000100`,
		`agent_tag_gateway_log_rotations_total 1`,
		`agent_tag_gateway_log_write_errors_total 1`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing line %s\n%s", want, out)
		}
	}
	if strings.Contains(out, "attacker-chosen") {
		t.Errorf("the owner of a failed proof became a label:\n%s", out)
	}
	m.TrustLoaded(false, time.Now())
	sb.Reset()
	_, _ = m.WriteTo(&sb)
	if !strings.Contains(sb.String(), "agent_tag_gateway_trust_loaded 0\n") ||
		!strings.Contains(sb.String(), "agent_tag_gateway_trust_last_success_timestamp_seconds 1700000000\n") {
		t.Errorf("a failed load must clear the gauge and keep the last success time:\n%s", sb.String())
	}
}

var sampleLine = regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\\n]|\\.)*"(,|\})?)+)? [-+0-9.eE]+(Inf|NaN)?$`)

func TestMetricsExpositionIsWellFormed(t *testing.T) {
	m := NewMetrics("v", "observe")
	m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "a\\b", Route: "/x/", Decision: DecisionForwarded, DurationMS: 3})
	var sb strings.Builder
	_, _ = m.WriteTo(&sb)
	helped := map[string]bool{}
	typed := map[string]string{}
	for _, line := range strings.Split(strings.TrimSuffix(sb.String(), "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "# HELP "):
			helped[strings.Fields(line)[2]] = true
		case strings.HasPrefix(line, "# TYPE "):
			f := strings.Fields(line)
			typed[f[2]] = f[3]
		default:
			if !sampleLine.MatchString(line) {
				t.Errorf("not a valid sample line: %q", line)
			}
		}
	}
	for name := range typed {
		if !helped[name] {
			t.Errorf("%s has a TYPE but no HELP", name)
		}
	}
	if typed["agent_tag_gateway_request_duration_seconds"] != "histogram" || typed["agent_tag_gateway_requests_total"] != "counter" {
		t.Errorf("types: %v", typed)
	}
}

func TestMetricsHistogramBuckets(t *testing.T) {
	m := NewMetrics("v", "observe")
	for _, ms := range []int64{5, 10, 11, 100, 400, 301000} { // 0.005 .. 301 s
		m.Log(LogRecord{Route: "/r/", Decision: DecisionForwarded, DurationMS: ms})
	}
	var sb strings.Builder
	_, _ = m.WriteTo(&sb)
	out := sb.String()
	for _, want := range []string{
		`_bucket{route="/r/",le="0.01"} 2`, // 5 ms and 10 ms: le is inclusive
		`_bucket{route="/r/",le="0.05"} 3`,
		`_bucket{route="/r/",le="0.1"} 4`,
		`_bucket{route="/r/",le="0.5"} 5`,
		`_bucket{route="/r/",le="300"} 5`,
		`_bucket{route="/r/",le="+Inf"} 6`,
		`_count{route="/r/"} 6`,
		`_sum{route="/r/"} 301.526`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %s\n%s", want, out)
		}
	}
}

func TestMetricsOwnerLabelsAreBounded(t *testing.T) {
	m := NewMetrics("v", "observe")
	for i := 0; i < maxOwnerLabels+10; i++ {
		m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: fmt.Sprintf("owner-%d", i), Route: "/r/", Decision: DecisionForwarded})
	}
	var sb strings.Builder
	_, _ = m.WriteTo(&sb)
	if n := strings.Count(sb.String(), "agent_tag_gateway_requests_total{"); n != maxOwnerLabels+1 {
		t.Errorf("%d request series, want %d owners plus the overflow series", n, maxOwnerLabels)
	}
	if !strings.Contains(sb.String(), `owner="`+OwnerOverflow+`",route="/r/",decision="forwarded"} 10`) {
		t.Errorf("overflow series missing:\n%s", sb.String())
	}
}

func TestMetricsConcurrent(t *testing.T) {
	m := NewMetrics("v", "observe")
	done := make(chan struct{})
	for i := 0; i < 8; i++ {
		go func() {
			for j := 0; j < 200; j++ {
				m.Log(LogRecord{Verdict: VerdictVerified, Mine: yes(), Owner: "o", Route: "/r/", Decision: DecisionForwarded, DurationMS: int64(j)})
				var sb strings.Builder
				_, _ = m.WriteTo(&sb)
			}
			done <- struct{}{}
		}()
	}
	for i := 0; i < 8; i++ {
		<-done
	}
	var sb strings.Builder
	_, _ = m.WriteTo(&sb)
	if !strings.Contains(sb.String(), `route="/r/",decision="forwarded"} 1600`+"\n") {
		t.Errorf("lost counts:\n%s", sb.String())
	}
}

func TestMultiLoggerSkipsNil(t *testing.T) {
	var a, b int
	l := MultiLogger(nil, loggerFunc(func(LogRecord) { a++ }), loggerFunc(func(LogRecord) { b++ }))
	l.Log(LogRecord{})
	if a != 1 || b != 1 {
		t.Errorf("a=%d b=%d", a, b)
	}
}

type loggerFunc func(LogRecord)

func (f loggerFunc) Log(r LogRecord) { f(r) }
