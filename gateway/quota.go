package gateway

import (
	"fmt"
	"math"
	"sync"
	"time"
)

// Values of QuotaRule.Per: whose usage a bucket counts.
const (
	QuotaPerTag     = "tag"     // one bucket per tag (the default)
	QuotaPerOwner   = "owner"   // one per owner key
	QuotaPerPurpose = "purpose" // one per purpose; tags without one share a bucket
	QuotaPerAll     = "all"     // one bucket shared by every request the rule matches
)

// Values of LogRecord.Quota.
const (
	QuotaOK       = "ok"
	QuotaExceeded = "exceeded"
)

// Values of LogRecord.QuotaLimit and of the limit label of the quota metric.
const (
	QuotaLimitRequests = "requests"
	QuotaLimitTokens   = "tokens"
)

// maxQuotaBuckets bounds the buckets a Limiter keeps. Only requests with a
// valid proof get a bucket, and the tag id of a valid proof is signed by a
// trusted key, so the number is small in practice; the bound keeps a
// misconfigured trust from growing it without limit. Idle buckets are
// dropped first; when none are, the subject shares the overflow bucket.
const maxQuotaBuckets = 50000

// quotaOverflow is the subject of a request whose own bucket does not fit.
const quotaOverflow = "_other"

// QuotaRule limits how much the requests it matches may use. It matches
// like a PolicyRule (every member that is set must match, a list matches when
// any entry does, and a rule that sets none matches every request with a
// valid proof), plus Tags, which match the tag id.
//
// A request is counted against every quota rule that matches it, and refused
// when any of them is used up. RequestsPerMinute is a token bucket: it holds
// Burst requests, refills at RequestsPerMinute per minute, and every admitted
// request takes one. TokensPerDay is a budget of model tokens (input plus
// output, as the upstream reports them in the usage object of the response)
// for the UTC day, counted per subject (see Per). The tokens of a response
// are known only after it ends, so the request that crosses the budget
// completes; the next one is refused.
type QuotaRule struct {
	// ID names the rule in the log, the metrics and the body of a 429.
	// Required, unique within the policy (quota ids share the namespace of
	// the allow and deny rule ids).
	ID string `json:"id"`
	// Message is shown to the client with the 429, next to the standard
	// advice: who to ask, where the request form is.
	Message string `json:"message,omitempty"`

	Owners    []string `json:"owners,omitempty"`
	OwnerKeys []string `json:"owner_keys,omitempty"`
	Agents    []string `json:"agents,omitempty"`
	Kinds     []string `json:"kinds,omitempty"`
	Purposes  []string `json:"purposes,omitempty"`
	Routes    []string `json:"routes,omitempty"`
	// Tags match the tag id ("*" allowed).
	Tags []string `json:"tags,omitempty"`

	// Per says whose usage a bucket counts: "tag" (default), "owner",
	// "purpose" or "all".
	Per string `json:"per,omitempty"`
	// RequestsPerMinute is the refill rate of the request bucket; 0 sets no
	// rate limit.
	RequestsPerMinute int `json:"requests_per_minute,omitempty"`
	// Burst is the size of the request bucket: how many requests may come
	// at once. Defaults to RequestsPerMinute.
	Burst int `json:"burst,omitempty"`
	// TokensPerDay is the token budget of a UTC day; 0 sets none.
	TokensPerDay int64 `json:"tokens_per_day,omitempty"`

	match PolicyRule
}

func (q *QuotaRule) matches(res Result, path string) bool {
	return q.match.matches(res, path) && anyGlob(q.Tags, res.TagID)
}

func (q *QuotaRule) burst() int {
	if q.Burst > 0 {
		return q.Burst
	}
	return q.RequestsPerMinute
}

// check validates a rule as ParsePolicy reads it.
func (q *QuotaRule) check() error {
	if q.RequestsPerMinute < 0 || q.Burst < 0 || q.TokensPerDay < 0 {
		return fmt.Errorf("policy: quota %q: requests_per_minute, burst and tokens_per_day cannot be negative", q.ID)
	}
	if q.RequestsPerMinute == 0 && q.TokensPerDay == 0 {
		return fmt.Errorf("policy: quota %q sets neither requests_per_minute nor tokens_per_day", q.ID)
	}
	if q.Burst > 0 && q.RequestsPerMinute == 0 {
		return fmt.Errorf("policy: quota %q has a burst but no requests_per_minute", q.ID)
	}
	switch q.Per {
	case "":
		q.Per = QuotaPerTag
	case QuotaPerTag, QuotaPerOwner, QuotaPerPurpose, QuotaPerAll:
	default:
		return fmt.Errorf("policy: quota %q: per must be tag, owner, purpose or all, not %q", q.ID, q.Per)
	}
	for _, list := range [][]string{q.Tags} {
		for _, v := range list {
			if v == "" {
				return fmt.Errorf("policy: quota %q has an empty entry", q.ID)
			}
		}
	}
	return nil
}

// subject names whose bucket a request uses.
func (q *QuotaRule) subject(res Result) string {
	switch q.Per {
	case QuotaPerOwner:
		if res.KID != "" {
			return res.KID
		}
		return res.Owner
	case QuotaPerPurpose:
		if res.Purpose == "" {
			return "(none)"
		}
		return res.Purpose
	case QuotaPerAll:
		return "*"
	}
	return res.TagID
}

// QuotaUse is how much of one rule a request's subject has used; the log
// carries one for every rule that applied to the request.
type QuotaUse struct {
	Rule string `json:"rule"`
	// RequestsLeft is the whole requests left in the bucket after this one,
	// RPM its rate; absent when the rule sets no rate.
	RequestsLeft *int `json:"requests_left,omitempty"`
	RPM          int  `json:"rpm,omitempty"`
	// TokensUsed is the tokens used on the UTC day (after this response),
	// TokensLimit the budget; absent when the rule sets no budget.
	TokensUsed  int64 `json:"tokens_used,omitempty"`
	TokensLimit int64 `json:"tokens_limit,omitempty"`
}

// QuotaCheck is the outcome of Limiter.Admit.
type QuotaCheck struct {
	// Exceeded is true when a quota is used up; Rule is the first rule that
	// is, Limit says which of its limits, and RetryAfter how long the client
	// should wait. Message is the operator's message of the rule.
	Exceeded   bool
	Rule       string
	Limit      string
	RetryAfter time.Duration
	Message    string
	// Uses has one entry for every rule that applied, in policy order.
	Uses []QuotaUse

	charges []quotaCharge
}

// Metered reports whether the request's tokens must be counted: a matching
// rule has a daily token budget.
func (c *QuotaCheck) Metered() bool { return c != nil && len(c.charges) > 0 }

type quotaCharge struct {
	q   *QuotaRule
	key bucketKey
	idx int // index into QuotaCheck.Uses
}

type bucketKey struct{ rule, subject string }

type bucket struct {
	req  float64 // requests available, up to the burst
	last time.Time
	day  int64 // days since the epoch, UTC, that used counts
	used int64
	seen time.Time
}

// Limiter holds the buckets of the quota rules. It survives a reload of the
// policy: a bucket belongs to a rule id and a subject, and takes the limits
// of the rule as they are when it is used. It is safe for concurrent use.
// The time is an argument everywhere, so tests drive it with a fake clock.
type Limiter struct {
	mu      sync.Mutex
	buckets map[bucketKey]*bucket
}

// NewLimiter returns an empty Limiter.
func NewLimiter() *Limiter { return &Limiter{buckets: map[bucketKey]*bucket{}} }

// Len returns the number of buckets.
func (l *Limiter) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

// Admit counts one request against the rules that match it. When a quota is
// used up and enforce is true the request is not counted anywhere (a refused
// request costs nothing); with enforce false (observe mode) the use is still
// recorded, as far as the buckets allow, so the log shows what would have
// happened. res must be a result with a valid proof.
func (l *Limiter) Admit(rules []*QuotaRule, res Result, now time.Time, enforce bool) *QuotaCheck {
	c := &QuotaCheck{}
	if len(rules) == 0 {
		return c
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	type item struct {
		q *QuotaRule
		k bucketKey
		b *bucket
	}
	items := make([]item, 0, len(rules))
	for _, q := range rules {
		k, b := l.get(q, q.subject(res), now)
		l.refill(b, q, now)
		items = append(items, item{q, k, b})
	}
	for _, it := range items {
		q, b := it.q, it.b
		switch {
		case q.RequestsPerMinute > 0 && b.req < 1:
			c.Exceeded, c.Rule, c.Limit, c.Message = true, q.ID, QuotaLimitRequests, q.Message
			c.RetryAfter = time.Duration(math.Ceil((1 - b.req) / (float64(q.RequestsPerMinute) / 60) * float64(time.Second)))
		case q.TokensPerDay > 0 && b.used >= q.TokensPerDay:
			c.Exceeded, c.Rule, c.Limit, c.Message = true, q.ID, QuotaLimitTokens, q.Message
			c.RetryAfter = nextDay(now).Sub(now)
		}
		if c.Exceeded {
			break
		}
	}
	counted := !(c.Exceeded && enforce)
	for i, it := range items {
		if counted {
			if it.q.RequestsPerMinute > 0 {
				it.b.req = math.Max(0, it.b.req-1)
			}
			if it.q.TokensPerDay > 0 {
				c.charges = append(c.charges, quotaCharge{it.q, it.k, i})
			}
		}
		c.Uses = append(c.Uses, useOf(it.q, it.b))
	}
	return c
}

// Charge adds the tokens of a finished response to the token budgets the
// request was counted against, and updates the Uses of the check to match.
func (l *Limiter) Charge(c *QuotaCheck, tokens int64, now time.Time) {
	if !c.Metered() || tokens <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, ch := range c.charges {
		b := l.buckets[ch.key]
		if b == nil { // dropped as idle while the response was running
			_, b = l.get(ch.q, ch.key.subject, now)
		}
		l.refill(b, ch.q, now)
		b.used += tokens
		b.seen = now
		c.Uses[ch.idx] = useOf(ch.q, b)
	}
}

// get returns the bucket of a rule and subject, creating it full.
func (l *Limiter) get(q *QuotaRule, subject string, now time.Time) (bucketKey, *bucket) {
	k := bucketKey{q.ID, subject}
	if b := l.buckets[k]; b != nil {
		b.seen = now
		return k, b
	}
	if len(l.buckets) >= maxQuotaBuckets {
		l.sweep(now)
		if len(l.buckets) >= maxQuotaBuckets {
			k = bucketKey{q.ID, quotaOverflow}
			if b := l.buckets[k]; b != nil {
				b.seen = now
				return k, b
			}
		}
	}
	b := &bucket{req: float64(q.burst()), last: now, day: unixDay(now), seen: now}
	l.buckets[k] = b
	return k, b
}

// sweep drops the buckets that have not been used for a day. The caller
// holds the lock.
func (l *Limiter) sweep(now time.Time) {
	for k, b := range l.buckets {
		if now.Sub(b.seen) > 24*time.Hour {
			delete(l.buckets, k)
		}
	}
}

// refill brings a bucket up to now: it adds the requests that came back and
// starts a new day's token count.
func (l *Limiter) refill(b *bucket, q *QuotaRule, now time.Time) {
	if q.RequestsPerMinute > 0 {
		if el := now.Sub(b.last); el > 0 {
			b.req = math.Min(float64(q.burst()), b.req+el.Seconds()*float64(q.RequestsPerMinute)/60)
		} else if b.req > float64(q.burst()) { // the policy lowered the burst
			b.req = float64(q.burst())
		}
	}
	if now.After(b.last) {
		b.last = now
	}
	if d := unixDay(now); d > b.day {
		b.day, b.used = d, 0
	}
}

func useOf(q *QuotaRule, b *bucket) QuotaUse {
	u := QuotaUse{Rule: q.ID}
	if q.RequestsPerMinute > 0 {
		left := int(math.Floor(b.req + 1e-9))
		u.RequestsLeft, u.RPM = &left, q.RequestsPerMinute
	}
	if q.TokensPerDay > 0 {
		u.TokensUsed, u.TokensLimit = b.used, q.TokensPerDay
	}
	return u
}

func unixDay(t time.Time) int64 { return t.UTC().Unix() / 86400 }

// nextDay returns the start of the UTC day after t.
func nextDay(t time.Time) time.Time { return time.Unix((unixDay(t)+1)*86400, 0).UTC() }
