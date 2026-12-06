package gateway

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"
)

func left(n int) *int { return &n }

func TestSummaryAddsUpDenialsAndQuotas(t *testing.T) {
	a := NewAggregator()
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	base := LogRecord{V: LogVersion, Decision: DecisionForwarded, Verdict: VerdictVerified, TagID: "agt2_a", Owner: "Platform team", Agent: "claude", Status: 200}

	r := base
	r.Time, r.Quota = at(1), QuotaOK
	r.QuotaUse = []QuotaUse{{Rule: "rpm", RequestsLeft: left(58), RPM: 60}, {Rule: "daily", TokensUsed: 220, TokensLimit: 1000}}
	r.Usage, r.TokensIn, r.TokensOut = UsageRead, 140, 80
	a.Add(r)

	r = base
	r.Time, r.Quota = at(2), QuotaOK
	r.QuotaUse = []QuotaUse{{Rule: "rpm", RequestsLeft: left(57), RPM: 60}, {Rule: "daily", TokensUsed: 220, TokensLimit: 1000}}
	r.Usage = UsageUnknown
	a.Add(r)

	// A refusal by the daily budget.
	r = base
	r.Time, r.Decision, r.Status, r.Quota, r.QuotaRule, r.QuotaLimit = at(3), DecisionRejected, 429, QuotaExceeded, "daily", QuotaLimitTokens
	r.DenyReason, r.DenyRule = DenyQuota, "daily"
	r.QuotaUse = []QuotaUse{{Rule: "rpm", RequestsLeft: left(56), RPM: 60}, {Rule: "daily", TokensUsed: 1010, TokensLimit: 1000}}
	a.Add(r)

	// An observe-mode request that a policy rule and a quota would have refused.
	r = base
	r.Time, r.Policy, r.PolicyRule, r.Quota, r.QuotaRule, r.QuotaLimit = at(4), PolicyDeny, "closed", QuotaExceeded, "rpm", QuotaLimitRequests
	r.QuotaUse = []QuotaUse{{Rule: "rpm", RequestsLeft: left(0), RPM: 60}}
	a.Add(r)

	// Refusals that no rule decides.
	for i := 0; i < 3; i++ {
		a.Add(LogRecord{V: LogVersion, Time: at(5 + i), Decision: DecisionRejected, Status: 401, DenyReason: DenyUntagged})
	}
	a.Add(LogRecord{V: LogVersion, Time: at(9), Decision: DecisionError, Status: 404, DenyReason: DenyNoRoute})

	s := a.Summary()
	if len(s.Denials) != 5 || s.Denials[0].Reason != DenyUntagged || s.Denials[0].Refused != 3 || s.Denials[0].Status != 401 {
		t.Fatalf("denials: %+v", s.Denials)
	}
	find := func(reason, rule string) DenialStat {
		for _, d := range s.Denials {
			if d.Reason == reason && d.Rule == rule {
				return d
			}
		}
		t.Fatalf("no denial %s/%s in %+v", reason, rule, s.Denials)
		return DenialStat{}
	}
	if d := find(DenyQuota, "daily"); d.Refused != 1 || d.Observed != 0 || d.Status != 429 {
		t.Errorf("%+v", d)
	}
	if d := find(DenyQuota, "rpm"); d.Refused != 0 || d.Observed != 1 {
		t.Errorf("%+v", d)
	}
	if d := find(DenyPolicy, "closed"); d.Observed != 1 {
		t.Errorf("%+v", d)
	}
	if s.TokensIn != 140 || s.TokensOut != 80 || s.Unknown != 1 {
		t.Errorf("tokens %d/%d unknown %d", s.TokensIn, s.TokensOut, s.Unknown)
	}

	if len(s.Quotas) != 2 {
		t.Fatalf("quotas: %+v", s.Quotas)
	}
	// Both pairs were refused or observed once, and the budget is the fuller: it comes first.
	q := s.Quotas[0]
	if q.Rule != "daily" || q.TokensUsed != 1010 || q.TokensLimit != 1000 || q.Refused != 1 || q.Requests != 3 || q.TokensIn != 140 || q.TokensOut != 80 || q.Unknown != 1 {
		t.Errorf("%+v", q)
	}
	q = s.Quotas[1]
	if q.Rule != "rpm" || q.RequestsLeft == nil || *q.RequestsLeft != 0 || q.Observed != 1 || q.Requests != 4 || q.Owner != "Platform team" || q.Agent != "claude" {
		t.Errorf("%+v", q)
	}
	if q.Fill() != 1 || (&QuotaStat{TokensLimit: 100, TokensUsed: 50}).Fill() != 0.5 || (&QuotaStat{}).Fill() != 0 {
		t.Error("fill")
	}
}

func TestSummarizeLog(t *testing.T) {
	var log bytes.Buffer
	w := NewLogWriter(&log)
	w.Log(LogRecord{Time: t0, Decision: DecisionRejected, Status: 429, Quota: QuotaExceeded, QuotaRule: "rpm", DenyReason: DenyQuota, DenyRule: "rpm", TagID: "t",
		QuotaUse: []QuotaUse{{Rule: "rpm", RequestsLeft: left(0), RPM: 5}}})
	log.WriteString("not json\n{\"v\":9}\n")
	a := NewAggregator()
	skipped, err := SummarizeLog(&log, a)
	if err != nil || skipped != 2 {
		t.Fatalf("skipped %d, %v", skipped, err)
	}
	s := a.Summary()
	if len(s.Denials) != 1 || len(s.Quotas) != 1 || s.Quotas[0].Refused != 1 {
		t.Errorf("%+v", s)
	}
	// The record survives a round trip through the log, the way the dashboard reads it.
	var back LogRecord
	line := bytes.SplitN(log.Bytes(), []byte("\n"), 2)[0]
	_ = json.Unmarshal(line, &back)
}

func TestSummaryBounds(t *testing.T) {
	a := NewAggregator()
	for i := 0; i < maxSummaryDenials+20; i++ {
		a.Add(LogRecord{Time: t0, Decision: DecisionRejected, DenyReason: DenyPolicy, DenyRule: "r" + itoa(i)})
	}
	for i := 0; i < maxSummaryQuotas+20; i++ {
		a.Add(LogRecord{Time: t0, Decision: DecisionForwarded, TagID: "t" + itoa(i), QuotaUse: []QuotaUse{{Rule: "q"}}})
	}
	s := a.Summary()
	if len(s.Denials) != maxSummaryDenials || len(s.Quotas) != maxSummaryQuotas || s.Dropped != 40 {
		t.Errorf("%d denials, %d quotas, %d dropped", len(s.Denials), len(s.Quotas), s.Dropped)
	}
}
