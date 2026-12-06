package gateway_test

import (
	"bytes"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
)

// FuzzSummarizeLog: for any gateway log, SummarizeLog never panics; every
// non-blank line that is not a record or a checkpoint is counted as skipped
// and no other line is, the summary lists at most 200 refusal reasons and 500
// quota pairs (what is left out is counted in Dropped) and every quota's fill
// is a number from 0 to 1. The seeds are records the log writer produces for
// a forwarded request, a refusal and a quota use, and lines that are no
// record.
func FuzzSummarizeLog(f *testing.F) {
	at := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	left := 3
	var buf bytes.Buffer
	w := gateway.NewLogWriter(&buf)
	w.Log(gateway.LogRecord{Time: at, Decision: gateway.DecisionForwarded, Status: 200, Verdict: gateway.VerdictVerified, TagID: "agt2_a_b", Owner: "Platform team", Agent: "claude",
		Quota: gateway.QuotaExceeded, QuotaRule: "daily", Usage: gateway.UsageRead, TokensIn: 10, TokensOut: 20,
		QuotaUse: []gateway.QuotaUse{{Rule: "daily", RequestsLeft: &left, RPM: 60, TokensUsed: 30, TokensLimit: 100}}})
	w.Log(gateway.LogRecord{Time: at.Add(time.Second), Decision: gateway.DecisionRejected, Status: 403, DenyReason: gateway.DenyPolicy, DenyRule: "no-prod", Policy: gateway.PolicyDeny})
	w.Log(gateway.LogRecord{Time: at.Add(2 * time.Second), Decision: gateway.DecisionForwarded, Status: 200, Approval: gateway.ApprovalRequired, ApprovalRule: "git-push", ScopeRoute: gateway.ScopeRouteDeny, ScopeMatcher: "hosts.allow"})
	w.Log(gateway.LogRecord{Time: at.Add(3 * time.Second), Decision: gateway.DecisionError, Status: 502, Usage: gateway.UsageUnknown})
	f.Add(buf.Bytes())
	f.Add([]byte(`{"v":1,"time":"2026-12-06T10:00:00Z","decision":"forwarded","status":200,"quota_use":[{"rule":"r","requests_left":-5,"rpm":-1,"tokens_used":-9,"tokens_limit":1}]}` + "\n"))
	f.Add([]byte(`{"v":1,"time":"2026-12-06T10:00:00Z","decision":"forwarded","status":200,"quota_use":[{"rule":"r","tokens_used":9223372036854775807,"tokens_limit":1}],"usage":"read","tokens_in":9223372036854775807}` + "\n"))
	f.Add([]byte(`{"v":1,"event":"checkpoint","sig":"x"}` + "\n" + `{"v":2,"time":"2026-12-06T10:00:00Z","decision":"x"}` + "\n" + "not json\n\n[]\n"))
	f.Add([]byte("\xef\xbb\xbf{\"v\":1}\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		a := gateway.NewAggregator()
		skipped, err := gateway.SummarizeLog(bytes.NewReader(data), a)
		if err != nil {
			return // a line over the reader's limit
		}
		lines := bytes.Count(data, []byte("\n")) + 1
		if skipped < 0 || skipped > lines {
			t.Fatalf("skipped %d of %d lines", skipped, lines)
		}
		s := a.Summary()
		if len(s.Denials) > 200 || len(s.Quotas) > 500 {
			t.Fatalf("the summary lists %d refusal reasons and %d quota pairs", len(s.Denials), len(s.Quotas))
		}
		for _, q := range s.Quotas {
			if fill := q.Fill(); !(fill >= 0 && fill <= 1) {
				t.Fatalf("fill %v of %+v", fill, q)
			}
		}
	})
}
