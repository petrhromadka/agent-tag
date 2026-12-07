package e2e

// End-to-end tests of the gateway's quotas, structured refusals and upstream
// identity (spec section 14.11): the real agent-tag binary in front of a fake
// model API that answers with response bodies in the shapes the vendors
// document (gateway/testdata). Requests carry real, freshly signed launch
// proofs. Everything listens on 127.0.0.1 with a system-chosen port.

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
)

// usageUpstream is a fake model API that answers with recorded usage bodies:
// an Anthropic message on /v1/messages, an OpenAI chat completion on
// /v1/chat/completions, an Anthropic stream with a final usage event on
// /v1/stream and a stream without any usage on /v1/stream-nousage.
type usageUpstream struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []seenReq
	// gzip makes the upstream compress every body, whatever the request
	// asks for, as an upstream behind a compressing proxy does.
	gzip bool
}

// write sends a body, gzip-compressed when the upstream is set to.
func (u *usageUpstream) write(w http.ResponseWriter, body []byte) {
	if !u.gzip {
		_, _ = w.Write(body)
		return
	}
	w.Header().Set("Content-Encoding", "gzip")
	zw := gzip.NewWriter(w)
	_, _ = zw.Write(body)
	_ = zw.Close()
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "gateway", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newUsageUpstream(t *testing.T) *usageUpstream {
	t.Helper()
	messages := readFixture(t, "anthropic_message_usage.json")
	chat := readFixture(t, "openai_chat_usage.json")
	stream := readFixture(t, "anthropic_stream.sse")
	u := &usageUpstream{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.reqs = append(u.reqs, seenReq{Method: r.Method, URI: r.RequestURI, Header: r.Header.Clone(), Body: body})
		u.mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/stream"):
			w.Header().Set("Content-Type", "text/event-stream")
			u.write(w, stream)
		case strings.HasSuffix(r.URL.Path, "/stream-nousage"):
			w.Header().Set("Content-Type", "text/event-stream")
			u.write(w, []byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: [DONE]\n\n"))
		case strings.HasSuffix(r.URL.Path, "/chat/completions"):
			w.Header().Set("Content-Type", "application/json")
			u.write(w, chat)
		default:
			w.Header().Set("Content-Type", "application/json")
			u.write(w, messages)
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *usageUpstream) seen() []seenReq {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]seenReq(nil), u.reqs...)
}

// quotaRecord is the subset of a gateway log line that the quota tests check.
type quotaRecord struct {
	gwRecord
	Time       time.Time `json:"time"`
	Quota      string    `json:"quota"`
	QuotaRule  string    `json:"quota_rule"`
	QuotaLimit string    `json:"quota_limit"`
	QuotaUse   []struct {
		Rule         string `json:"rule"`
		RequestsLeft *int   `json:"requests_left"`
		RPM          int    `json:"rpm"`
		TokensUsed   int64  `json:"tokens_used"`
		TokensLimit  int64  `json:"tokens_limit"`
	} `json:"quota_use"`
	RetryAfter       int64  `json:"retry_after"`
	TokensIn         int64  `json:"tokens_in"`
	TokensOut        int64  `json:"tokens_out"`
	Usage            string `json:"usage"`
	DenyReason       string `json:"deny_reason"`
	DenyRule         string `json:"deny_rule"`
	UpstreamIdentity string `json:"upstream_identity"`
}

func quotaRecords(t *testing.T, g *gwProc, n int) []quotaRecord {
	t.Helper()
	g.wait(n)
	data, err := os.ReadFile(g.log)
	if err != nil {
		t.Fatal(err)
	}
	var out []quotaRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r quotaRecord
		if chain.IsCheckpoint([]byte(line)) {
			continue
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, r)
	}
	// A record is written when its response is done, which can be after the
	// next request was answered: the order of the requests is the order of
	// their times.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out
}

// denyBody is the JSON body of a refusal.
type denyReply struct {
	Type  string `json:"type"`
	Error struct {
		Type    string `json:"type"`
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	Rule    string `json:"rule"`
	Fix     string `json:"fix"`
}

func decodeReply(t *testing.T, body []byte) denyReply {
	t.Helper()
	var d denyReply
	if err := json.Unmarshal(body, &d); err != nil {
		t.Fatalf("not a refusal body: %q", body)
	}
	return d
}

// wantDeny checks a refusal: status, the Agent-Tag-Deny-Reason field, the
// members of the body and the matching log record.
func wantDeny(t *testing.T, what string, status int, hdr http.Header, body []byte, wantStatus int, reason, verdict, rule string) denyReply {
	t.Helper()
	d := decodeReply(t, body)
	code := "agent_tag_" + strings.NewReplacer("-", "_", ":", "_").Replace(reason)
	if status != wantStatus || hdr.Get("Agent-Tag-Deny-Reason") != reason || hdr.Get("Content-Type") != "application/json" {
		t.Errorf("%s: status %d, deny reason %q, content type %q", what, status, hdr.Get("Agent-Tag-Deny-Reason"), hdr.Get("Content-Type"))
	}
	if d.Type != "error" || d.Error.Code != code || d.Error.Type == "" || !strings.HasPrefix(d.Error.Message, "agent-tag gateway: ") {
		t.Errorf("%s: error object %+v", what, d.Error)
	}
	if d.Reason != reason || d.Verdict != verdict || d.Rule != rule || d.Fix == "" {
		t.Errorf("%s: body %+v, want reason %s verdict %s rule %q and a fix", what, d, reason, verdict, rule)
	}
	return d
}

func (f *gwFixture) valid(target string, body []byte) *http.Request {
	f.t.Helper()
	return f.requestBody(craft{signer: f.ownerKey(), cert: f.validCert("")}, target, body)
}

func writePolicy(t *testing.T, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.json")
	writeFile(t, p, text)
	return p
}

func TestGatewayQuotas(t *testing.T) {
	bin := buildBinary(t)

	t.Run("the 429 comes after N requests", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		pol := writePolicy(t, `{"version":1,"quotas":[{"id":"burst3","per":"tag","requests_per_minute":1,"burst":3,"message":"Ask #ai-platform for a larger quota."}]}`)
		gw := startGateway(t, f.e, up.srv.URL, "require", "--policy", pol)
		target := gw.url + "/anthropic/v1/messages"
		for i := 1; i <= 5; i++ {
			status, hdr, body := post(t, f.valid(target, []byte(postBody)))
			if i <= 3 {
				if status != 200 || !strings.Contains(string(body), `"usage"`) {
					t.Fatalf("request %d: %d %s", i, status, body)
				}
				continue
			}
			d := wantDeny(t, fmt.Sprintf("request %d", i), status, hdr, body, 429, "quota-exceeded", "verified", "burst3")
			if ra, err := strconv.Atoi(hdr.Get("Retry-After")); err != nil || ra < 1 || ra > 60 {
				t.Errorf("Retry-After %q: a token comes back within a minute", hdr.Get("Retry-After"))
			}
			if d.Error.Type != "rate_limit_error" || d.Fix != "Ask #ai-platform for a larger quota." || !strings.Contains(d.Error.Message, "Ask #ai-platform") {
				t.Errorf("the operator's message is missing: %+v", d)
			}
		}
		if n := len(up.seen()); n != 3 {
			t.Errorf("the upstream saw %d requests, want 3", n)
		}
		recs := quotaRecords(t, gw, 5)
		for i, r := range recs {
			if i < 3 {
				if r.Decision != "forwarded" || r.Quota != "ok" || len(r.QuotaUse) != 1 || r.QuotaUse[0].RequestsLeft == nil || *r.QuotaUse[0].RequestsLeft != 2-i || r.QuotaUse[0].RPM != 1 {
					t.Errorf("record %d: %+v", i+1, r)
				}
				continue
			}
			if r.Decision != "rejected" || r.Status != 429 || r.Quota != "exceeded" || r.QuotaRule != "burst3" || r.QuotaLimit != "requests" ||
				r.DenyReason != "quota-exceeded" || r.DenyRule != "burst3" || r.RetryAfter < 1 {
				t.Errorf("record %d: %+v", i+1, r)
			}
		}
		m := metricsAt(t, gw.url)
		wantLines(t, m,
			`agent_tag_gateway_quota_denials_total{rule="burst3",limit="requests",enforced="true"} 2`,
			`agent_tag_gateway_denials_total{reason="quota-exceeded"} 2`,
			`agent_tag_gateway_quota_rules 1`)
	})

	t.Run("the token budget is counted from the usage of the responses", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		pol := writePolicy(t, `{"version":1,"quotas":[{"id":"daily","tokens_per_day":500}]}`)
		gw := startGateway(t, f.e, up.srv.URL, "require", "--policy", pol)
		target := gw.url + "/anthropic/v1/messages"
		// Each response reports 150 input tokens (120 plus cache) and 80 output tokens: 230.
		for i := 1; i <= 3; i++ {
			req := f.valid(target, []byte(postBody))
			req.Header.Set("Accept-Encoding", "gzip") // the gateway asks the upstream for a body it can read
			if status, _, body := post(t, req); status != 200 {
				t.Fatalf("request %d: %d %s", i, status, body)
			}
		}
		before := time.Now().UTC()
		status, hdr, body := post(t, f.valid(target, []byte(postBody)))
		after := time.Now().UTC()
		wantDeny(t, "the request over the budget", status, hdr, body, 429, "quota-exceeded", "verified", "daily")
		ra, err := strconv.Atoi(hdr.Get("Retry-After"))
		midnight := func(t time.Time) int {
			return int(time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, time.UTC).Sub(t).Seconds())
		}
		if err != nil || ra < midnight(after)-1 || ra > midnight(before)+1 {
			t.Errorf("Retry-After %q, want the seconds to midnight UTC (%d to %d)", hdr.Get("Retry-After"), midnight(after), midnight(before))
		}
		for _, r := range up.seen() {
			if r.Header.Get("Accept-Encoding") != "" {
				t.Errorf("the upstream was asked for %q: a compressed body has no usage to read", r.Header.Get("Accept-Encoding"))
			}
		}
		recs := quotaRecords(t, gw, 4)
		for i, want := range []int64{230, 460, 690} {
			r := recs[i]
			if r.Usage != "read" || r.TokensIn != 150 || r.TokensOut != 80 || len(r.QuotaUse) != 1 || r.QuotaUse[0].TokensUsed != want || r.QuotaUse[0].TokensLimit != 500 {
				t.Errorf("record %d: %+v", i+1, r)
			}
		}
		if r := recs[3]; r.QuotaLimit != "tokens" || r.Status != 429 || r.DenyRule != "daily" {
			t.Errorf("record 4: %+v", r)
		}
		wantLines(t, metricsAt(t, gw.url),
			`agent_tag_gateway_tokens_total{owner="`+ownerName+`",direction="input"} 450`,
			`agent_tag_gateway_tokens_total{owner="`+ownerName+`",direction="output"} 240`,
			`agent_tag_gateway_quota_denials_total{rule="daily",limit="tokens",enforced="true"} 1`)
	})

	t.Run("a gzip upstream counts the same tokens as a plain one", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		up.gzip = true
		pol := writePolicy(t, `{"version":1,"quotas":[{"id":"daily","tokens_per_day":500}]}`)
		gw := startGateway(t, f.e, up.srv.URL, "require", "--policy", pol)
		// The same three responses as above (230 tokens each), compressed, then a stream (222).
		for i := 1; i <= 3; i++ {
			if status, _, body := post(t, f.valid(gw.url+"/anthropic/v1/messages", []byte(postBody))); status != 200 || !bytes.HasPrefix(body, []byte{0x1f, 0x8b}) { // the client gets the compressed body as it is
				t.Fatalf("request %d: %d %q", i, status, body)
			}
		}
		status, hdr, body := post(t, f.valid(gw.url+"/anthropic/v1/messages", []byte(postBody)))
		wantDeny(t, "the request over the budget", status, hdr, body, 429, "quota-exceeded", "verified", "daily")
		recs := quotaRecords(t, gw, 4)
		for i, want := range []int64{230, 460, 690} {
			r := recs[i]
			if r.Usage != "read" || r.TokensIn != 150 || r.TokensOut != 80 || len(r.QuotaUse) != 1 || r.QuotaUse[0].TokensUsed != want {
				t.Errorf("record %d: %+v", i+1, r)
			}
		}
		f2 := newGWFixture(t, bin)
		gw2 := startGateway(t, f2.e, up.srv.URL, "require", "--policy", writePolicy(t, `{"version":1,"quotas":[{"id":"daily","tokens_per_day":100000}]}`))
		if status, _, body := post(t, f2.valid(gw2.url+"/anthropic/v1/stream", []byte(postBody))); status != 200 || !bytes.HasPrefix(body, []byte{0x1f, 0x8b}) {
			t.Fatalf("stream: %d %q", status, body)
		}
		if r := quotaRecords(t, gw2, 1)[0]; r.Usage != "read" || r.TokensIn != 180 || r.TokensOut != 42 || r.QuotaUse[0].TokensUsed != 222 {
			t.Errorf("the compressed stream: %+v", r)
		}
	})

	t.Run("streams count from the final usage event, otherwise as unknown", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		pol := writePolicy(t, `{"version":1,"quotas":[{"id":"daily","tokens_per_day":100000}]}`)
		gw := startGateway(t, f.e, up.srv.URL, "require", "--policy", pol)
		for _, path := range []string{"/anthropic/v1/stream", "/anthropic/v1/stream-nousage"} {
			if status, _, body := post(t, f.valid(gw.url+path, []byte(postBody))); status != 200 || !bytes.Contains(body, []byte("data:")) {
				t.Fatalf("%s: %d %s", path, status, body)
			}
		}
		recs := quotaRecords(t, gw, 2)
		// The fixture: message_start says 150 input and 30 cache reads, message_delta 42 output.
		if r := recs[0]; r.Usage != "read" || r.TokensIn != 180 || r.TokensOut != 42 || r.QuotaUse[0].TokensUsed != 222 {
			t.Errorf("the stream with a usage event: %+v", r)
		}
		if r := recs[1]; r.Usage != "unknown" || r.TokensIn != 0 || r.QuotaUse[0].TokensUsed != 222 {
			t.Errorf("the stream without one: %+v", r)
		}
		wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_usage_unknown_total{route="/anthropic/"} 1`)
	})

	t.Run("observe mode logs what a quota would refuse and refuses nothing", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		pol := writePolicy(t, `{"version":1,"quotas":[{"id":"one","requests_per_minute":1,"burst":1}]}`)
		gw := startGateway(t, f.e, up.srv.URL, "observe", "--policy", pol)
		for i := range 3 {
			if status, _, body := post(t, f.valid(gw.url+"/anthropic/v1/messages", []byte(postBody))); status != 200 {
				t.Fatalf("request %d: %d %s", i+1, status, body)
			}
		}
		recs := quotaRecords(t, gw, 3)
		if recs[0].Quota != "ok" || recs[1].Quota != "exceeded" || recs[2].Quota != "exceeded" || recs[2].Decision != "forwarded" || recs[2].DenyReason != "" {
			t.Errorf("%+v", recs)
		}
		wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_quota_denials_total{rule="one",limit="requests",enforced="false"} 2`)
		if n := len(up.seen()); n != 3 {
			t.Errorf("the upstream saw %d requests", n)
		}
	})

	t.Run("a quota applies only to what it matches", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		pol := writePolicy(t, `{"version":1,"quotas":[{"id":"others","owners":["Somebody else"],"requests_per_minute":1,"burst":1}]}`)
		gw := startGateway(t, f.e, up.srv.URL, "require", "--policy", pol)
		for i := range 3 {
			if status, _, body := post(t, f.valid(gw.url+"/anthropic/v1/messages", []byte(postBody))); status != 200 {
				t.Fatalf("request %d: %d %s", i+1, status, body)
			}
		}
		for _, r := range quotaRecords(t, gw, 3) {
			if r.Quota != "" || len(r.QuotaUse) != 0 {
				t.Errorf("a quota of another owner applied: %+v", r)
			}
		}
	})
}

func TestGatewayDenyBodies(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	up := newUsageUpstream(t)
	pol := writePolicy(t, `{"version":1,"deny":[{"id":"closed","owners":["`+ownerName+`"],"routes":["/anthropic/v1/closed"],"reason":"this endpoint is closed","message":"Ask #ai-platform for access."}]}`)
	gw := startGateway(t, f.e, up.srv.URL, "require", "--policy", pol, "--max-body", "1KiB")
	target := gw.url + "/anthropic/v1/messages"

	t.Run("untagged", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(postBody))
		req.Header.Set("Content-Type", "application/json")
		status, hdr, body := post(t, req)
		d := wantDeny(t, "untagged", status, hdr, body, 401, "untagged", "untagged", "")
		if hdr.Get("Accept-Signature") == "" || !strings.Contains(d.Fix, "agent-tag run --proxy") {
			t.Errorf("a 401 asks for a proof and says how: %v %q", hdr, d.Fix)
		}
	})
	t.Run("a verification failure names its reason", func(t *testing.T) {
		req := f.valid(target, []byte(postBody))
		req.Body = io.NopCloser(strings.NewReader(strings.Replace(postBody, "héllo", "hallo", 1))) // changed after signing
		req.ContentLength = int64(len(strings.Replace(postBody, "héllo", "hallo", 1)))
		status, hdr, body := post(t, req)
		wantDeny(t, "digest-mismatch", status, hdr, body, 403, "digest-mismatch", "claim-invalid", "")
	})
	t.Run("replay", func(t *testing.T) {
		signed := f.valid(target, []byte(postBody))
		again := signed.Clone(signed.Context())
		again.Body = io.NopCloser(strings.NewReader(postBody))
		if status, _, _ := post(t, signed); status != 200 {
			t.Fatalf("the first request: %d", status)
		}
		status, hdr, body := post(t, again)
		wantDeny(t, "replay", status, hdr, body, 403, "replay", "claim-invalid", "")
	})
	t.Run("an expired launch certificate", func(t *testing.T) {
		cert := f.validCert("")
		now := time.Now()
		cert.IssuedAt, cert.ExpiresAt = now.Add(-70*time.Minute).Unix(), now.Add(-10*time.Minute).Unix()
		status, hdr, body := post(t, f.requestBody(craft{signer: f.ownerKey(), cert: cert}, target, []byte(postBody)))
		wantDeny(t, "launch-cert-expired", status, hdr, body, 403, "launch-cert-expired", "claim-invalid", "")
	})
	t.Run("a policy rule, with the operator's message", func(t *testing.T) {
		status, hdr, body := post(t, f.valid(gw.url+"/anthropic/v1/closed", []byte(postBody)))
		d := wantDeny(t, "policy-denied", status, hdr, body, 403, "policy-denied", "verified", "closed")
		if d.Fix != "Ask #ai-platform for access." || !strings.Contains(d.Error.Message, "this endpoint is closed") || !strings.Contains(d.Error.Message, "Ask #ai-platform for access.") {
			t.Errorf("%+v", d)
		}
	})
	t.Run("no route", func(t *testing.T) {
		status, hdr, body := post(t, f.valid(gw.url+"/nowhere/v1/messages", []byte(postBody)))
		wantDeny(t, "no-route", status, hdr, body, 404, "no-route", "verified", "")
	})
	t.Run("a body over the limit", func(t *testing.T) {
		big := []byte(`{"pad":"` + strings.Repeat("x", 2048) + `"}`)
		status, hdr, body := post(t, f.valid(target, big))
		wantDeny(t, "body-too-large", status, hdr, body, 413, "body-too-large", "none", "")
	})
	t.Run("a path with a dot segment", func(t *testing.T) {
		status, hdr, body := post(t, f.valid(gw.url+"/anthropic/v1/./messages", []byte(postBody)))
		wantDeny(t, "bad-path", status, hdr, body, 400, "bad-path", "verified", "")
	})
	t.Run("the log names every refusal", func(t *testing.T) {
		want := map[string]int{"untagged": 1, "digest-mismatch": 1, "replay": 1, "launch-cert-expired": 1, "policy-denied": 1, "no-route": 1, "body-too-large": 1, "bad-path": 1}
		recs := quotaRecords(t, gw, 9)
		got := map[string]int{}
		for _, r := range recs {
			if r.DenyReason != "" {
				got[r.DenyReason]++
			}
		}
		for k, n := range want {
			if got[k] != n {
				t.Errorf("deny_reason %s: %d records, want %d (%v)", k, got[k], n, got)
			}
		}
		m := metricsAt(t, gw.url)
		wantLines(t, m, `agent_tag_gateway_denials_total{reason="untagged"} 1`, `agent_tag_gateway_denials_total{reason="policy-denied"} 1`, `agent_tag_gateway_denials_total{reason="no-route"} 1`)
	})
	t.Run("an upstream that cannot be reached", func(t *testing.T) {
		g := startGateway(t, f.e, "http://127.0.0.1:1", "require")
		status, hdr, body := post(t, f.valid(g.url+"/anthropic/v1/messages", []byte(postBody)))
		wantDeny(t, "upstream-error", status, hdr, body, 502, "upstream-error", "none", "")
		if r := quotaRecords(t, g, 1)[0]; r.DenyReason != "upstream-error" || r.Decision != "error" {
			t.Errorf("%+v", r)
		}
	})
}

func TestGatewayUpstreamIdentity(t *testing.T) {
	bin := buildBinary(t)

	t.Run("the identity goes upstream only after a valid proof", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		// Observe mode forwards requests whose proof fails, which is where the identity must stay off.
		gw := startGateway(t, f.e, up.srv.URL, "observe", "--upstream-identity", "header,body")
		target := gw.url + "/anthropic/v1/messages"

		// 1. A valid proof, an Anthropic request that sets its own metadata.user_id.
		body1 := `{"model":"claude-test","max_tokens":16,"metadata":{"user_id":"somebody-else"},"messages":[{"role":"user","content":"a <b> & c"}]}`
		req := f.valid(target, []byte(body1))
		req.Header.Set("Agent-Tag-Verified-Owner", "forged")
		if status, _, b := post(t, req); status != 200 {
			t.Fatalf("valid anthropic request: %d %s", status, b)
		}
		// 2. A valid proof, an OpenAI chat completion.
		if status, _, b := post(t, f.valid(gw.url+"/anthropic/v1/chat/completions", []byte(`{"model":"gpt-test","user":"somebody-else","messages":[]}`))); status != 200 {
			t.Fatalf("valid openai request: %d %s", status, b)
		}
		// 3. A proof that fails (the body changed after signing) with identity fields of its own.
		bad := f.valid(target, []byte(postBody))
		changed := `{"model":"claude-test","max_tokens":16,"messages":[]}`
		bad.Body, bad.ContentLength = io.NopCloser(strings.NewReader(changed)), int64(len(changed))
		bad.Header.Set("Agent-Tag-Verified-Owner", "forged")
		bad.Header.Set("Agent-Tag-Verified-Tag", "forged")
		if status, _, b := post(t, bad); status != 200 {
			t.Fatalf("observe mode forwards a failed proof: %d %s", status, b)
		}
		// 4. No proof at all, with identity fields of its own.
		un, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(changed))
		un.Header.Set("Content-Type", "application/json")
		un.Header.Set("Agent-Tag-Verified-Owner", "forged")
		un.Header.Set("Agent-Tag-Launch", "forged")
		if status, _, b := post(t, un); status != 200 {
			t.Fatalf("observe mode forwards an untagged request: %d %s", status, b)
		}

		seen := up.seen()
		if len(seen) != 4 {
			t.Fatalf("the upstream saw %d requests", len(seen))
		}
		for i, r := range seen[:2] {
			if got := r.Header.Get("Agent-Tag-Verified-Owner"); got != "Petr Hrom%C3%A1dka" {
				t.Errorf("request %d: owner %q", i+1, got)
			}
			if r.Header.Get("Agent-Tag-Verified-Tag") != f.id || !launchIDRe.MatchString(r.Header.Get("Agent-Tag-Launch")) {
				t.Errorf("request %d: tag %q launch %q", i+1, r.Header.Get("Agent-Tag-Verified-Tag"), r.Header.Get("Agent-Tag-Launch"))
			}
			for _, h := range []string{"Signature", "Signature-Input", "Content-Digest", "Agent-Tag-Token", "Agent-Tag-Delegation", "X-Agent-Tag"} {
				if r.Header.Get(h) != "" {
					t.Errorf("request %d: the proof field %s reached the upstream", i+1, h)
				}
			}
		}
		// The body: the end-user field is the tag id, the rest is what the client sent.
		var b1 struct {
			Metadata struct {
				UserID string `json:"user_id"`
			} `json:"metadata"`
			Messages []struct{ Content string } `json:"messages"`
		}
		if err := json.Unmarshal(seen[0].Body, &b1); err != nil || b1.Metadata.UserID != f.id || b1.Messages[0].Content != "a <b> & c" {
			t.Errorf("anthropic body: %v %s", err, seen[0].Body)
		}
		var b2 struct {
			User             string `json:"user"`
			SafetyIdentifier string `json:"safety_identifier"`
		}
		if err := json.Unmarshal(seen[1].Body, &b2); err != nil || b2.User != f.id || b2.SafetyIdentifier != f.id {
			t.Errorf("openai body: %v %s", err, seen[1].Body)
		}
		// The failed proof and the missing one: nothing but what the client sent, and no verified field.
		for i, r := range seen[2:] {
			for _, h := range []string{"Agent-Tag-Verified-Owner", "Agent-Tag-Verified-Tag", "Agent-Tag-Launch"} {
				if v := r.Header.Get(h); v != "" {
					t.Errorf("request %d (no valid proof): %s = %q reached the upstream", i+3, h, v)
				}
			}
			if string(r.Body) != changed {
				t.Errorf("request %d: the body was rewritten: %s", i+3, r.Body)
			}
		}
		recs := quotaRecords(t, gw, 4)
		for i, want := range []string{"header,body", "header,body", "", ""} {
			if recs[i].UpstreamIdentity != want {
				t.Errorf("record %d: upstream_identity %q, want %q", i+1, recs[i].UpstreamIdentity, want)
			}
		}
		wantLines(t, metricsAt(t, gw.url), `agent_tag_gateway_upstream_identity_total{via="header,body"} 2`)
	})

	t.Run("header only leaves the body alone, and the default sends nothing", func(t *testing.T) {
		f := newGWFixture(t, bin)
		up := newUsageUpstream(t)
		for _, extra := range [][]string{{"--upstream-identity", "header"}, nil} {
			gw := startGateway(t, f.e, up.srv.URL, "require", extra...)
			if status, _, b := post(t, f.valid(gw.url+"/anthropic/v1/messages", []byte(postBody))); status != 200 {
				t.Fatalf("%d %s", status, b)
			}
		}
		seen := up.seen()
		if len(seen) != 2 {
			t.Fatalf("%d requests", len(seen))
		}
		if seen[0].Header.Get("Agent-Tag-Verified-Tag") != f.id || string(seen[0].Body) != postBody {
			t.Errorf("header mode: tag %q, body %s", seen[0].Header.Get("Agent-Tag-Verified-Tag"), seen[0].Body)
		}
		for _, h := range []string{"Agent-Tag-Verified-Owner", "Agent-Tag-Verified-Tag", "Agent-Tag-Launch"} {
			if v := seen[1].Header.Get(h); v != "" {
				t.Errorf("without --upstream-identity, %s = %q reached the upstream", h, v)
			}
		}
	})

	t.Run("flags are checked", func(t *testing.T) {
		f := newGWFixture(t, bin)
		for _, c := range []struct {
			args []string
			code int
			want string
		}{
			{[]string{"--upstream-identity", "cookie"}, 2, "want off, header, body or header,body"},
			{[]string{"--authz", "--upstream-identity", "body"}, 2, "does not apply with --authz"},
			{[]string{"--check", "--authz", "--upstream-identity", "header"}, 0, "gateway configuration ok (authz-observe)"},
		} {
			out, errs, code := f.e.do(append([]string{"gateway"}, c.args...)...)
			if code != c.code || !strings.Contains(out+errs, c.want) {
				t.Errorf("gateway %v: exit %d, want %d containing %q:\n%s%s", c.args, code, c.code, c.want, out, errs)
			}
		}
		pol := writePolicy(t, `{"version":1,"quotas":[{"id":"a","requests_per_minute":5},{"id":"b","tokens_per_day":10}]}`)
		out, errs, code := f.e.do("gateway", "--check", "--policy", pol)
		if code != 0 || !strings.Contains(out+errs, "policy with 0 deny and 0 allow rules and 2 quotas") {
			t.Errorf("--check: %d\n%s%s", code, out, errs)
		}
		bad := writePolicy(t, `{"version":1,"quotas":[{"id":"a"}]}`)
		if _, errs, code := f.e.do("gateway", "--check", "--policy", bad); code != 1 || !strings.Contains(errs, "neither requests_per_minute nor tokens_per_day") {
			t.Errorf("a quota without limits: %d %s", code, errs)
		}
	})
}

// startAuthz starts `agent-tag gateway --authz` on 127.0.0.1:0, as
// startGateway starts the proxy.
func startAuthz(t *testing.T, e *env, mode string, extra ...string) *gwProc {
	t.Helper()
	logPath := filepath.Join(t.TempDir(), "authz.jsonl")
	args := append([]string{"gateway", "--authz", "--listen", "127.0.0.1:0", "--mode", mode, "--log", logPath, "--reload", "0"}, extra...)
	c := e.cmd(args...)
	out := &lineWatcher{found: make(chan string, 1)}
	c.Stdout, c.Stderr = out, out
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t.Cleanup(func() {
		_ = c.Process.Kill()
		t.Logf("gateway ended: %v", <-done)
	})
	select {
	case url := <-out.found:
		return &gwProc{t: t, url: url, log: logPath, out: out, cmd: c, done: done}
	case err := <-done:
		done <- err
		t.Fatalf("authz endpoint exited: %v\n%s", err, out.String())
	case <-time.After(30 * time.Second):
		t.Fatalf("authz endpoint did not start:\n%s", out.String())
	}
	return nil
}

func TestGatewayAuthzQuotasAndIdentity(t *testing.T) {
	bin := buildBinary(t)
	f := newGWFixture(t, bin)
	pol := writePolicy(t, `{"version":1,"quotas":[{"id":"two","requests_per_minute":1,"burst":2,"message":"Ask #ai-platform."},{"id":"tokens","tokens_per_day":10}]}`)
	gw := startAuthz(t, f.e, "require", "--policy", pol, "--upstream-identity", "header")
	target := gw.url + "/anthropic/v1/messages"
	for i := 1; i <= 2; i++ {
		status, hdr, body := post(t, f.valid(target, []byte(postBody)))
		if status != 200 {
			t.Fatalf("check %d: %d %s", i, status, body)
		}
		// The front proxy copies these to the upstream request; a request without a valid proof never gets them.
		if hdr.Get("Agent-Tag-Verified-Owner") != "Petr Hrom%C3%A1dka" || hdr.Get("Agent-Tag-Verified-Tag") != f.id || !launchIDRe.MatchString(hdr.Get("Agent-Tag-Launch")) {
			t.Errorf("check %d: identity fields %v", i, hdr)
		}
		if rm := hdr.Get("X-Envoy-Auth-Headers-To-Remove"); !strings.Contains(rm, "agent-tag-token") || strings.Contains(rm, "agent-tag-launch") {
			t.Errorf("check %d: the proof fields are not listed for removal: %v", i, hdr)
		}
	}
	status, hdr, body := post(t, f.valid(target, []byte(postBody)))
	d := wantDeny(t, "third check", status, hdr, body, 429, "quota-exceeded", "verified", "two")
	if ra, err := strconv.Atoi(hdr.Get("Retry-After")); err != nil || ra < 1 || d.Fix != "Ask #ai-platform." {
		t.Errorf("Retry-After %q fix %q", hdr.Get("Retry-After"), d.Fix)
	}
	if hdr.Get("Agent-Tag-Verified-Owner") != "" {
		t.Error("a refusal carries no identity")
	}
	// An untagged check is refused with the structured body and no identity.
	req, _ := http.NewRequest(http.MethodPost, target, strings.NewReader(postBody))
	status, hdr, body = post(t, req)
	wantDeny(t, "untagged check", status, hdr, body, 401, "untagged", "untagged", "")
	if hdr.Get("Agent-Tag-Verified-Tag") != "" {
		t.Error("an untagged check got an identity")
	}
	recs := quotaRecords(t, gw, 4)
	if recs[0].UpstreamIdentity != "header" || recs[2].DenyReason != "quota-exceeded" || recs[3].DenyReason != "untagged" || recs[3].UpstreamIdentity != "" {
		t.Errorf("%+v", recs)
	}
}
