package gateway

import (
	"strings"
	"testing"
	"time"
)

// A fake clock: every test below moves time by hand.
var t0 = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func mustPolicy(t *testing.T, text string) *Policy {
	t.Helper()
	p, err := ParsePolicy([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func ok(tagID string) Result {
	return Result{Verdict: VerdictVerified, TagID: tagID, KID: "0123456789abcdef0123456789abcdef", Owner: "Platform team", Agent: "claude", Purpose: "review"}
}

// admit counts one request against the matching rules and reports whether it passed.
func admit(l *Limiter, p *Policy, res Result, now time.Time, enforce bool) *QuotaCheck {
	return l.Admit(p.QuotaRules(res, "/anthropic/v1/messages"), res, now, enforce)
}

func TestQuotaBucketBurstAndRefill(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"quotas":[{"id":"rpm","requests_per_minute":6,"burst":3}]}`)
	l := NewLimiter()
	res := ok("agt2_a")
	for i := 0; i < 3; i++ {
		if c := admit(l, p, res, t0, true); c.Exceeded {
			t.Fatalf("request %d of the burst was refused", i+1)
		}
	}
	c := admit(l, p, res, t0, true)
	if !c.Exceeded || c.Rule != "rpm" || c.Limit != QuotaLimitRequests {
		t.Fatalf("the 4th request: %+v", c)
	}
	// 6 a minute is one every 10 seconds.
	if c.RetryAfter != 10*time.Second {
		t.Errorf("retry after %s, want 10s", c.RetryAfter)
	}
	if c := admit(l, p, res, t0.Add(9*time.Second), true); !c.Exceeded || c.RetryAfter != time.Second {
		t.Errorf("at 9s: %+v", c)
	}
	if c := admit(l, p, res, t0.Add(10*time.Second), true); c.Exceeded {
		t.Errorf("at 10s a token is back: %+v", c)
	}
	if c := admit(l, p, res, t0.Add(10*time.Second), true); !c.Exceeded {
		t.Error("the refilled token is used once")
	}
	// A long pause refills to the burst and no further.
	later := t0.Add(time.Hour)
	for i := 0; i < 3; i++ {
		if c := admit(l, p, res, later, true); c.Exceeded {
			t.Fatalf("after the pause, request %d was refused", i+1)
		}
	}
	if !admit(l, p, res, later, true).Exceeded {
		t.Error("the bucket holds the burst, not more")
	}
}

func TestQuotaReportsRequestsLeft(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"quotas":[{"id":"rpm","requests_per_minute":60}]}`)
	l := NewLimiter()
	c := admit(l, p, ok("agt2_a"), t0, true)
	if len(c.Uses) != 1 || c.Uses[0].Rule != "rpm" || c.Uses[0].RequestsLeft == nil || *c.Uses[0].RequestsLeft != 59 || c.Uses[0].RPM != 60 {
		t.Errorf("uses %+v (burst defaults to the rate, so 59 are left)", c.Uses)
	}
}

func TestQuotaRefusedRequestCostsNothing(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"quotas":[
		{"id":"tight","requests_per_minute":1,"burst":1},
		{"id":"wide","requests_per_minute":1,"burst":100}]}`)
	l := NewLimiter()
	res := ok("agt2_a")
	admit(l, p, res, t0, true)
	for i := 0; i < 5; i++ {
		if c := admit(l, p, res, t0, true); !c.Exceeded || c.Rule != "tight" {
			t.Fatalf("%+v", c)
		}
	}
	// "wide" was charged once, for the admitted request, not for the five
	// refused ones: 99 left, one comes back in a minute, the next takes one.
	c := admit(l, p, res, t0.Add(time.Minute), true)
	if c.Exceeded || *c.Uses[1].RequestsLeft != 99 {
		t.Errorf("%+v %d", c, *c.Uses[1].RequestsLeft)
	}
}

func TestQuotaObserveModeCountsButDoesNotRefuse(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"quotas":[{"id":"rpm","requests_per_minute":1,"burst":1}]}`)
	l := NewLimiter()
	res := ok("agt2_a")
	admit(l, p, res, t0, false)
	c := admit(l, p, res, t0, false)
	if !c.Exceeded || c.Rule != "rpm" {
		t.Fatalf("%+v: the excess is reported", c)
	}
	if *c.Uses[0].RequestsLeft != 0 {
		t.Errorf("the bucket does not go below zero: %d", *c.Uses[0].RequestsLeft)
	}
}

func TestQuotaPerSubject(t *testing.T) {
	for _, c := range []struct {
		per      string
		a, b     Result
		separate bool
	}{
		{"tag", ok("agt2_a"), ok("agt2_b"), true},
		{"owner", ok("agt2_a"), ok("agt2_b"), false},
		{"owner", ok("agt2_a"), Result{Verdict: VerdictVerified, TagID: "agt2_c", KID: "ffffffffffffffffffffffffffffffff", Owner: "Platform team"}, true},
		{"purpose", ok("agt2_a"), Result{Verdict: VerdictVerified, TagID: "agt2_c", KID: "ffffffffffffffffffffffffffffffff", Purpose: "review"}, false},
		{"purpose", ok("agt2_a"), Result{Verdict: VerdictVerified, TagID: "agt2_c", Purpose: "other"}, true},
		{"all", ok("agt2_a"), Result{Verdict: VerdictVerified, TagID: "agt2_c", Owner: "x"}, false},
	} {
		p := mustPolicy(t, `{"version":1,"quotas":[{"id":"q","per":"`+c.per+`","requests_per_minute":1,"burst":1}]}`)
		l := NewLimiter()
		admit(l, p, c.a, t0, true)
		got := admit(l, p, c.b, t0, true)
		if got.Exceeded == c.separate {
			t.Errorf("per %s: the second subject was refused=%v, separate buckets=%v", c.per, got.Exceeded, c.separate)
		}
	}
}

func TestQuotaMatchers(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"quotas":[
		{"id":"claude-only","agents":["claude"],"requests_per_minute":1,"burst":1},
		{"id":"route","routes":["/openai/"],"requests_per_minute":1},
		{"id":"tagged","tags":["agt2_x*"],"requests_per_minute":1}]}`)
	res := ok("agt2_a")
	if got := p.QuotaRules(res, "/anthropic/v1/messages"); len(got) != 1 || got[0].ID != "claude-only" {
		t.Errorf("%v", got)
	}
	if got := p.QuotaRules(res, "/openai/v1/chat/completions"); len(got) != 2 {
		t.Errorf("%v", got)
	}
	if got := p.QuotaRules(ok("agt2_xyz"), "/anthropic/v1/messages"); len(got) != 2 || got[1].ID != "tagged" {
		t.Errorf("%v", got)
	}
}

func TestQuotaTokensPerDay(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"quotas":[{"id":"daily","tokens_per_day":1000}]}`)
	l := NewLimiter()
	res := ok("agt2_a")
	now := time.Date(2026, 12, 6, 23, 0, 0, 0, time.UTC)

	c := admit(l, p, res, now, true)
	if c.Exceeded || !c.Metered() {
		t.Fatalf("%+v", c)
	}
	l.Charge(c, 600, now)
	if c.Uses[0].TokensUsed != 600 || c.Uses[0].TokensLimit != 1000 {
		t.Errorf("%+v", c.Uses[0])
	}
	// The request that crosses the budget completes: its tokens are known only afterwards.
	c = admit(l, p, res, now, true)
	if c.Exceeded {
		t.Fatalf("600 of 1000 used: %+v", c)
	}
	l.Charge(c, 600, now)
	c = admit(l, p, res, now, true)
	if !c.Exceeded || c.Limit != QuotaLimitTokens || c.Rule != "daily" {
		t.Fatalf("1200 of 1000 used: %+v", c)
	}
	if c.RetryAfter != time.Hour { // until midnight UTC
		t.Errorf("retry after %s, want 1h0m0s", c.RetryAfter)
	}
	// Another tag has its own budget.
	if c := admit(l, p, ok("agt2_b"), now, true); c.Exceeded {
		t.Error("the budget is per tag")
	}
	// The next UTC day starts empty.
	if c := admit(l, p, res, now.Add(time.Hour), true); c.Exceeded {
		t.Errorf("a new day: %+v", c)
	}
}

func TestQuotaChargeIgnoresUnmeteredAndEmpty(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"quotas":[{"id":"rpm","requests_per_minute":5}]}`)
	l := NewLimiter()
	c := admit(l, p, ok("agt2_a"), t0, true)
	if c.Metered() {
		t.Error("a quota without a token budget meters nothing")
	}
	l.Charge(c, 100, t0) // must not panic or count
	var none *QuotaCheck
	if none.Metered() {
		t.Error("nil check")
	}
}

func TestQuotaSurvivesRulesChanging(t *testing.T) {
	l := NewLimiter()
	res := ok("agt2_a")
	p := mustPolicy(t, `{"version":1,"quotas":[{"id":"rpm","requests_per_minute":60,"burst":10}]}`)
	for i := 0; i < 10; i++ {
		admit(l, p, res, t0, true)
	}
	// A reload with a smaller burst takes effect on the bucket that exists.
	p2 := mustPolicy(t, `{"version":1,"quotas":[{"id":"rpm","requests_per_minute":60,"burst":2}]}`)
	for i := 0; i < 2; i++ {
		if c := admit(l, p2, res, t0.Add(time.Hour), true); c.Exceeded {
			t.Fatalf("request %d", i+1)
		}
	}
	if !admit(l, p2, res, t0.Add(time.Hour), true).Exceeded {
		t.Error("the bucket is capped at the new burst")
	}
}

func TestQuotaBucketLimit(t *testing.T) {
	l := NewLimiter()
	q := &QuotaRule{ID: "q", RequestsPerMinute: 1, Per: QuotaPerTag}
	for i := 0; i < maxQuotaBuckets+10; i++ {
		l.Admit([]*QuotaRule{q}, Result{TagID: "t" + itoa(i)}, t0, true)
	}
	if n := l.Len(); n > maxQuotaBuckets+1 {
		t.Errorf("%d buckets, the limit is %d (plus the overflow bucket)", n, maxQuotaBuckets)
	}
	// A day later every bucket is idle and room is made.
	l.Admit([]*QuotaRule{q}, Result{TagID: "fresh"}, t0.Add(48*time.Hour), true)
	if n := l.Len(); n > 2 {
		t.Errorf("%d buckets after the sweep", n)
	}
}

func itoa(i int) string {
	const digits = "0123456789"
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{digits[i%10]}, b...)
	}
	return string(b)
}

func TestParseQuotaPolicy(t *testing.T) {
	for _, c := range []struct{ name, text, want string }{
		{"no id", `{"version":1,"quotas":[{"requests_per_minute":1}]}`, "quota 1 has no id"},
		{"duplicate id", `{"version":1,"deny":[{"id":"a","owners":["x"]}],"quotas":[{"id":"a","requests_per_minute":1}]}`, `rule id "a" is used twice`},
		{"no limit", `{"version":1,"quotas":[{"id":"q"}]}`, "neither requests_per_minute nor tokens_per_day"},
		{"negative", `{"version":1,"quotas":[{"id":"q","requests_per_minute":-1}]}`, "cannot be negative"},
		{"burst alone", `{"version":1,"quotas":[{"id":"q","burst":3,"tokens_per_day":5}]}`, "burst but no requests_per_minute"},
		{"bad per", `{"version":1,"quotas":[{"id":"q","per":"agent","requests_per_minute":1}]}`, "per must be tag, owner, purpose or all"},
		{"bad key", `{"version":1,"quotas":[{"id":"q","owner_keys":["zz"],"requests_per_minute":1}]}`, "owner key"},
		{"bad route", `{"version":1,"quotas":[{"id":"q","routes":["x"],"requests_per_minute":1}]}`, "must start with"},
		{"unknown member", `{"version":1,"quotas":[{"id":"q","requests_per_hour":1}]}`, "unknown field"},
		{"allow message", `{"version":1,"allow":[{"id":"a","owners":["x"],"message":"hi"}]}`, "has a message"},
		{"long message", `{"version":1,"quotas":[{"id":"q","requests_per_minute":1,"message":"` + strings.Repeat("x", 2000) + `"}]}`, "message is longer"},
	} {
		_, err := ParsePolicy([]byte(c.text))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	p := mustPolicy(t, `{"version":1,"no_allow_message":"ask #ai","quotas":[{"id":"all","requests_per_minute":10}]}`)
	if p.Quotas() != 1 || p.Eval(ok("a"), "/x").Action != PolicyAllow {
		t.Error("a quota alone allows everything the policy lets through")
	}
	if len(p.QuotaRules(ok("a"), "/x")) != 1 {
		t.Error("a quota without matchers applies to every verified request")
	}
}

func TestPolicyMessages(t *testing.T) {
	p := mustPolicy(t, `{"version":1,"no_allow_message":"ask #ai-platform",
		"deny":[{"id":"closed","owners":["x"],"reason":"closed","message":"see https://wiki/ai"}],
		"allow":[{"id":"a","owners":["Platform team"]}]}`)
	d := p.Eval(Result{Verdict: VerdictVerified, Owner: "x"}, "/r")
	if d.Rule != "closed" || d.Message != "see https://wiki/ai" {
		t.Errorf("%+v", d)
	}
	d = p.Eval(Result{Verdict: VerdictVerified, Owner: "y"}, "/r")
	if d.Rule != "" || d.Message != "ask #ai-platform" || !d.Denied() {
		t.Errorf("%+v", d)
	}
}
