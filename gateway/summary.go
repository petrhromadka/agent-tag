package gateway

import (
	"encoding/json"
	"io"
	"sort"
	"time"

	"github.com/petrhromadka/agent-tag/internal/authzen"
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// Limits of a Summary: a log of a long-running gateway names a bounded set of
// rules and tags, but a hostile or broken one must not grow the page.
const (
	maxSummaryDenials = 200
	maxSummaryQuotas  = 500
)

// DenialStat counts the requests the gateway refused (or, in observe mode,
// would have refused) for one reason and rule.
type DenialStat struct {
	// Reason is the Agent-Tag-Deny-Reason: untagged, digest-mismatch,
	// policy-denied, quota-exceeded, no-route, ...
	Reason string `json:"reason"`
	// Rule is the policy or quota rule that decided; empty for a reason
	// that no rule decides.
	Rule string `json:"rule,omitempty"`
	// Refused counts requests the gateway answered with a refusal. Observed
	// counts requests an observe-mode gateway let through that the policy
	// or a quota would have refused.
	Refused  int    `json:"refused"`
	Observed int    `json:"observed"`
	Last     string `json:"last"`
	// Status is the HTTP status of the newest refusal.
	Status int `json:"status,omitempty"`

	last time.Time
}

// QuotaStat is the use of one quota rule by one tag, as the log's newest
// record that names the pair shows it.
type QuotaStat struct {
	Rule  string `json:"rule"`
	TagID string `json:"tag_id"`
	Owner string `json:"owner,omitempty"`
	Agent string `json:"agent,omitempty"`
	// Requests counts the requests the rule applied to; Refused those it
	// refused, Observed those it would have refused in observe mode.
	Requests int `json:"requests"`
	Refused  int `json:"refused"`
	Observed int `json:"observed"`
	// RequestsLeft is the bucket after the newest request; nil when the rule
	// sets no rate. RPM is the rate.
	RequestsLeft *int `json:"requests_left,omitempty"`
	RPM          int  `json:"rpm,omitempty"`
	// TokensUsed is the day's tokens after the newest response that was
	// read; TokensLimit the budget (0: none).
	TokensUsed  int64 `json:"tokens_used"`
	TokensLimit int64 `json:"tokens_limit"`
	// TokensIn and TokensOut add up the usage read from the responses in
	// the log; Unknown counts metered responses whose usage was not read.
	TokensIn  int64  `json:"tokens_in"`
	TokensOut int64  `json:"tokens_out"`
	Unknown   int    `json:"unknown"`
	Last      string `json:"last"`

	last time.Time
	fill float64
}

// Summary is what a gateway log adds up to for the quotas and the refusals:
// the Gateway page of the dashboard and the gateway view of 'top' show it.
type Summary struct {
	// Denials are ordered by the requests they count, most first.
	Denials []DenialStat `json:"denials"`
	// Quotas are ordered by use: a pair that is used up first, then the
	// fullest.
	Quotas []QuotaStat `json:"quotas"`
	// Dropped counts pairs and reasons left out because the lists are full.
	Dropped int `json:"dropped,omitempty"`
	// TokensIn and TokensOut add up the usage read from all responses.
	TokensIn  int64 `json:"tokens_in"`
	TokensOut int64 `json:"tokens_out"`
	Unknown   int   `json:"unknown"`
}

// Aggregator adds up log records into a Summary.
type Aggregator struct {
	denials map[[2]string]*DenialStat
	quotas  map[[2]string]*QuotaStat
	sum     Summary
}

// NewAggregator returns an empty Aggregator.
func NewAggregator() *Aggregator {
	return &Aggregator{denials: map[[2]string]*DenialStat{}, quotas: map[[2]string]*QuotaStat{}}
}

// Add counts one record.
func (a *Aggregator) Add(rec LogRecord) {
	switch rec.Usage {
	case UsageRead:
		a.sum.TokensIn += rec.TokensIn
		a.sum.TokensOut += rec.TokensOut
	case UsageUnknown:
		a.sum.Unknown++
	}
	if rec.DenyReason != "" {
		a.denial(rec.DenyReason, rec.DenyRule, rec.Time, rec.Status, true)
	} else if rec.Decision == DecisionForwarded || rec.Decision == DecisionAllowed {
		// Observe mode: what the policy or a quota would have refused.
		if rec.Policy == PolicyDeny {
			a.denial(DenyPolicy, rec.PolicyRule, rec.Time, 0, false)
		}
		if rec.Quota == QuotaExceeded {
			a.denial(DenyQuota, rec.QuotaRule, rec.Time, 0, false)
		}
		if rec.ReceiptRoute == ReceiptRouteDeny {
			a.denial(DenyReceiptRoute, rec.Receipt, rec.Time, 0, false)
		}
		if rec.ScopeRoute == ScopeRouteDeny {
			a.denial(DenyToolScope, rec.ScopeMatcher, rec.Time, 0, false)
		}
		if rec.AuthZEN == authzen.StateDeny {
			a.denial(DenyAuthZEN, "", rec.Time, 0, false)
		}
		if rec.Approval == ApprovalRequired {
			a.denial(DenyApproval, rec.ApprovalRule, rec.Time, 0, false)
		}
	}
	for _, u := range rec.QuotaUse {
		s := a.quota(u.Rule, rec.TagID)
		if s == nil {
			continue
		}
		s.Requests++
		if rec.Quota == QuotaExceeded && rec.QuotaRule == u.Rule {
			if rec.DenyReason != "" {
				s.Refused++
			} else {
				s.Observed++
			}
		}
		switch rec.Usage {
		case UsageRead:
			if u.TokensLimit > 0 {
				s.TokensIn += rec.TokensIn
				s.TokensOut += rec.TokensOut
			}
		case UsageUnknown:
			if u.TokensLimit > 0 {
				s.Unknown++
			}
		}
		if rec.Time.Before(s.last) {
			continue
		}
		s.last = rec.Time
		s.Owner, s.Agent = rec.Owner, rec.Agent
		s.RequestsLeft, s.RPM = u.RequestsLeft, u.RPM
		s.TokensUsed, s.TokensLimit = u.TokensUsed, u.TokensLimit
	}
}

func (a *Aggregator) denial(reason, rule string, at time.Time, status int, refused bool) {
	k := [2]string{reason, rule}
	d := a.denials[k]
	if d == nil {
		if len(a.denials) >= maxSummaryDenials {
			a.sum.Dropped++
			return
		}
		d = &DenialStat{Reason: reason, Rule: rule}
		a.denials[k] = d
	}
	if refused {
		d.Refused++
	} else {
		d.Observed++
	}
	if !at.Before(d.last) {
		d.last = at
		if status != 0 {
			d.Status = status
		}
	}
}

func (a *Aggregator) quota(rule, tagID string) *QuotaStat {
	k := [2]string{rule, tagID}
	s := a.quotas[k]
	if s == nil {
		if len(a.quotas) >= maxSummaryQuotas {
			a.sum.Dropped++
			return nil
		}
		s = &QuotaStat{Rule: rule, TagID: tagID}
		a.quotas[k] = s
	}
	return s
}

// Summary returns the totals so far.
func (a *Aggregator) Summary() Summary {
	out := a.sum
	out.Denials = make([]DenialStat, 0, len(a.denials))
	for _, d := range a.denials {
		c := *d
		c.Last = c.last.UTC().Format(time.RFC3339)
		out.Denials = append(out.Denials, c)
	}
	sort.Slice(out.Denials, func(i, j int) bool {
		a, b := out.Denials[i], out.Denials[j]
		if x, y := a.Refused+a.Observed, b.Refused+b.Observed; x != y {
			return x > y
		}
		if a.Reason != b.Reason {
			return a.Reason < b.Reason
		}
		return a.Rule < b.Rule
	})
	out.Quotas = make([]QuotaStat, 0, len(a.quotas))
	for _, s := range a.quotas {
		c := *s
		c.Last = c.last.UTC().Format(time.RFC3339)
		c.fill = c.Fill()
		out.Quotas = append(out.Quotas, c)
	}
	sort.Slice(out.Quotas, func(i, j int) bool {
		a, b := out.Quotas[i], out.Quotas[j]
		if x, y := a.Refused+a.Observed > 0, b.Refused+b.Observed > 0; x != y {
			return x
		}
		if a.fill != b.fill {
			return a.fill > b.fill
		}
		if a.Rule != b.Rule {
			return a.Rule < b.Rule
		}
		return a.TagID < b.TagID
	})
	return out
}

// Fill returns how much of its limits the pair has used, from 0 to 1: the
// larger of the token budget used and the rate bucket emptied (the bucket
// is taken to hold one minute's requests).
func (s *QuotaStat) Fill() float64 {
	f := 0.0
	if s.TokensLimit > 0 {
		f = float64(s.TokensUsed) / float64(s.TokensLimit)
	}
	if s.RequestsLeft != nil && s.RPM > 0 {
		if g := 1 - float64(*s.RequestsLeft)/float64(s.RPM); g > f {
			f = g
		}
	}
	switch {
	case f < 0:
		return 0
	case f > 1:
		return 1
	}
	return f
}

// SummarizeLog reads a gateway log (JSON lines) into the aggregator and
// returns the number of lines that are not records.
func SummarizeLog(r io.Reader, a *Aggregator) (skipped int, err error) {
	err = telemetry.EachLine(r, func(_ int, line []byte) error {
		if chain.IsCheckpoint(line) {
			return nil // a checkpoint describes the log, not a request
		}
		if rec, ok := parseRecord(line); ok {
			a.Add(rec)
		} else {
			skipped++
		}
		return nil
	})
	return skipped, err
}

// parseRecord decodes one line of a gateway log; a line that is not a record
// of this version is not ok.
func parseRecord(line []byte) (LogRecord, bool) {
	var rec LogRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		return LogRecord{}, false
	}
	return rec, rec.V == LogVersion && !rec.Time.IsZero() && rec.Decision != ""
}
