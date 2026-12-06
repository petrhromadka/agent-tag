package gateway

import (
	"bufio"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MetricsContentType is the Content-Type of the Prometheus text exposition
// format version 0.0.4 that Metrics.WriteTo produces.
const MetricsContentType = "text/plain; version=0.0.4; charset=utf-8"

// DefaultBuckets are the upper bounds, in seconds, of the request duration
// histogram. Model API calls run from a fraction of a second to minutes for
// a long streamed answer, so the buckets go up to five minutes.
var DefaultBuckets = []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300}

// maxOwnerLabels bounds the number of distinct owner label values. The
// owner of a verified request is the display name in a tag signed by a
// trusted key, so the number is small in practice; the bound keeps a
// misconfigured trust from growing the metrics without limit.
const maxOwnerLabels = 256

// OwnerOverflow is the owner label value of requests whose owner would be
// the 257th distinct one.
const OwnerOverflow = "_other"

// Metrics counts what a gateway does and writes it in the Prometheus text
// format, with the standard library only. A Metrics is a Logger: give it to
// the handlers (next to the real log, see MultiLogger) and every request
// record updates the counters. It is safe for concurrent use.
//
// The series:
//
//	agent_tag_gateway_requests_total{verdict,owner,route,decision}
//	agent_tag_gateway_request_duration_seconds{route}   (histogram)
//	agent_tag_gateway_verification_failures_total{reason}
//	agent_tag_gateway_policy_denials_total{rule,reason,enforced}
//	agent_tag_gateway_denials_total{reason}
//	agent_tag_gateway_quota_denials_total{rule,limit,enforced}
//	agent_tag_gateway_tokens_total{owner,direction}
//	agent_tag_gateway_usage_unknown_total{route}
//	agent_tag_gateway_upstream_identity_total{via}
//	agent_tag_gateway_request_bytes_total, agent_tag_gateway_response_bytes_total
//	agent_tag_gateway_requests_in_flight
//	agent_tag_gateway_reloads_total{trigger,result}
//	agent_tag_gateway_log_write_errors_total, agent_tag_gateway_log_rotations_total
//	agent_tag_gateway_trust_loaded, agent_tag_gateway_trust_last_success_timestamp_seconds
//	agent_tag_gateway_policy_rules, agent_tag_gateway_quota_rules, agent_tag_gateway_policy_last_success_timestamp_seconds
//	agent_tag_gateway_start_time_seconds, agent_tag_gateway_info{version,mode}
//
// The owner label is set only for requests with a valid proof (the owner of
// a failed proof is an unverified claim and would let a client create label
// values); the route label is the configured route prefix, empty when no
// route matched.
type Metrics struct {
	buckets []float64
	version string
	mode    string
	started time.Time

	inFlight   atomic.Int64
	logErrors  atomic.Int64
	rotations  atomic.Int64
	reqBytes   atomic.Int64
	respBytes  atomic.Int64
	trustOK    atomic.Int64
	trustTime  atomic.Int64 // unix seconds of the last successful trust load
	policyN    atomic.Int64
	quotaN     atomic.Int64
	policyTime atomic.Int64 // unix seconds of the last successful policy load; 0 when none

	mu       sync.Mutex
	requests map[[4]string]int64 // verdict, owner, route, decision
	failures map[string]int64
	denials  map[[3]string]int64 // rule, reason, enforced
	refused  map[string]int64    // by deny reason
	qdenials map[[3]string]int64 // quota rule, limit, enforced
	tokens   map[[2]string]int64 // owner, direction
	unknown  map[string]int64    // responses whose usage was unreadable, by route
	identity map[string]int64    // by way
	reloads  map[[2]string]int64 // trigger, result
	owners   map[string]struct{}
	hist     map[string]*histogram // by route
}

type histogram struct {
	counts []int64 // per bucket, not cumulative
	inf    int64   // observations above the last bucket
	sum    float64
	n      int64
}

// NewMetrics returns an empty Metrics. version and mode are the labels of the
// info series.
func NewMetrics(version, mode string) *Metrics {
	return &Metrics{
		buckets:  DefaultBuckets,
		version:  version,
		mode:     mode,
		started:  time.Now(),
		requests: map[[4]string]int64{},
		failures: map[string]int64{},
		denials:  map[[3]string]int64{},
		refused:  map[string]int64{},
		qdenials: map[[3]string]int64{},
		tokens:   map[[2]string]int64{},
		unknown:  map[string]int64{},
		identity: map[string]int64{},
		reloads:  map[[2]string]int64{},
		owners:   map[string]struct{}{},
		hist:     map[string]*histogram{},
	}
}

// Log implements Logger: it counts one request record.
func (m *Metrics) Log(rec LogRecord) {
	verdict := rec.Verdict
	if verdict == "" {
		verdict = "none" // refused before verification: no route, body too large
	}
	owner := ""
	if rec.Mine != nil { // set exactly for requests with a valid proof
		owner = rec.Owner
	}
	secs := float64(rec.DurationMS) / 1000

	m.mu.Lock()
	defer m.mu.Unlock()
	if owner != "" {
		if _, ok := m.owners[owner]; !ok {
			if len(m.owners) >= maxOwnerLabels {
				owner = OwnerOverflow
			} else {
				m.owners[owner] = struct{}{}
			}
		}
	}
	m.requests[[4]string{verdict, owner, rec.Route, rec.Decision}]++
	if rec.Verdict == VerdictClaimInvalid && rec.Reason != "" {
		m.failures[rec.Reason]++
	}
	if rec.Policy == PolicyDeny {
		enforced := "true"
		if rec.Decision != DecisionRejected && rec.Decision != DecisionDenied {
			enforced = "false" // observe mode: logged, not enforced
		}
		reason := PolicyReasonNoAllowRule
		if rec.PolicyRule != "" {
			reason = PolicyReasonDenyRule
		}
		m.denials[[3]string{rec.PolicyRule, reason, enforced}]++
	}
	if rec.DenyReason != "" {
		m.refused[rec.DenyReason]++
	}
	if rec.Quota == QuotaExceeded {
		enforced := "true"
		if rec.Decision != DecisionRejected && rec.Decision != DecisionDenied {
			enforced = "false"
		}
		m.qdenials[[3]string{rec.QuotaRule, rec.QuotaLimit, enforced}]++
	}
	switch rec.Usage {
	case UsageRead:
		m.tokens[[2]string{owner, "input"}] += rec.TokensIn
		m.tokens[[2]string{owner, "output"}] += rec.TokensOut
	case UsageUnknown:
		m.unknown[rec.Route]++
	}
	if rec.UpstreamIdentity != "" {
		m.identity[rec.UpstreamIdentity]++
	}
	h := m.hist[rec.Route]
	if h == nil {
		h = &histogram{counts: make([]int64, len(m.buckets))}
		m.hist[rec.Route] = h
	}
	h.n++
	h.sum += secs
	placed := false
	for i, ub := range m.buckets {
		if secs <= ub {
			h.counts[i]++
			placed = true
			break
		}
	}
	if !placed {
		h.inf++
	}
	m.reqBytes.Add(rec.RequestBytes)
	m.respBytes.Add(rec.ResponseBytes)
}

// InFlight adds delta to the gauge of requests being served.
func (m *Metrics) InFlight(delta int64) { m.inFlight.Add(delta) }

// InFlightNow returns the requests being served now.
func (m *Metrics) InFlightNow() int64 { return m.inFlight.Load() }

// LogWriteError counts a failed write of the log.
func (m *Metrics) LogWriteError() { m.logErrors.Add(1) }

// LogRotated counts a rotation of the log file.
func (m *Metrics) LogRotated() { m.rotations.Add(1) }

// Reload counts one reload. trigger is how it started (signal, timer, file,
// http), ok whether everything loaded.
func (m *Metrics) Reload(trigger string, ok bool) {
	result := "ok"
	if !ok {
		result = "error"
	}
	m.mu.Lock()
	m.reloads[[2]string{trigger, result}]++
	m.mu.Unlock()
}

// TrustLoaded records the outcome of a trust load.
func (m *Metrics) TrustLoaded(ok bool, now time.Time) {
	if ok {
		m.trustOK.Store(1)
		m.trustTime.Store(now.Unix())
		return
	}
	m.trustOK.Store(0)
}

// PolicyLoaded records a successful load of a policy with n rules.
func (m *Metrics) PolicyLoaded(n int, now time.Time) {
	m.policyN.Store(int64(n))
	m.policyTime.Store(now.Unix())
}

// QuotaRulesLoaded records the number of quota rules of the loaded policy.
func (m *Metrics) QuotaRulesLoaded(n int) { m.quotaN.Store(int64(n)) }

// WriteTo writes every series in the Prometheus text format, in a stable
// order. It implements io.WriterTo.
func (m *Metrics) WriteTo(w io.Writer) (int64, error) {
	cw := &countWriter{w: bufio.NewWriter(w)}
	m.write(cw)
	err := cw.w.Flush()
	if cw.err != nil {
		err = cw.err
	}
	return cw.n, err
}

type countWriter struct {
	w   *bufio.Writer
	n   int64
	err error
}

func (c *countWriter) printf(format string, a ...any) {
	if c.err != nil {
		return
	}
	n, err := fmt.Fprintf(c.w, format, a...)
	c.n += int64(n)
	c.err = err
}

func (m *Metrics) write(w *countWriter) {
	m.mu.Lock()
	requests := make(map[[4]string]int64, len(m.requests))
	for k, v := range m.requests {
		requests[k] = v
	}
	failures := make(map[string]int64, len(m.failures))
	for k, v := range m.failures {
		failures[k] = v
	}
	denials := make(map[[3]string]int64, len(m.denials))
	for k, v := range m.denials {
		denials[k] = v
	}
	refused := make(map[string]int64, len(m.refused))
	for k, v := range m.refused {
		refused[k] = v
	}
	qdenials := make(map[[3]string]int64, len(m.qdenials))
	for k, v := range m.qdenials {
		qdenials[k] = v
	}
	tokens := make(map[[2]string]int64, len(m.tokens))
	for k, v := range m.tokens {
		tokens[k] = v
	}
	unknown := make(map[string]int64, len(m.unknown))
	for k, v := range m.unknown {
		unknown[k] = v
	}
	identity := make(map[string]int64, len(m.identity))
	for k, v := range m.identity {
		identity[k] = v
	}
	reloads := make(map[[2]string]int64, len(m.reloads))
	for k, v := range m.reloads {
		reloads[k] = v
	}
	hist := make(map[string]histogram, len(m.hist))
	for k, v := range m.hist {
		c := *v
		c.counts = append([]int64(nil), v.counts...)
		hist[k] = c
	}
	m.mu.Unlock()

	header := func(name, typ, help string) {
		w.printf("# HELP %s %s\n# TYPE %s %s\n", name, help, name, typ)
	}

	header("agent_tag_gateway_info", "gauge", "The gateway's version and mode; always 1.")
	w.printf("agent_tag_gateway_info{version=%s,mode=%s} 1\n", quote(m.version), quote(m.mode))
	header("agent_tag_gateway_start_time_seconds", "gauge", "Start time of the gateway, seconds since the Unix epoch.")
	w.printf("agent_tag_gateway_start_time_seconds %s\n", num(float64(m.started.Unix())))

	header("agent_tag_gateway_requests_total", "counter", "Requests by verification verdict, owner of a valid proof, route and decision.")
	keys := make([][4]string, 0, len(requests))
	for k := range requests {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return less(keys[i][:], keys[j][:]) })
	for _, k := range keys {
		w.printf("agent_tag_gateway_requests_total{verdict=%s,owner=%s,route=%s,decision=%s} %d\n",
			quote(k[0]), quote(k[1]), quote(k[2]), quote(k[3]), requests[k])
	}

	header("agent_tag_gateway_request_duration_seconds", "histogram", "Time from the arrival of a request to the end of its response, by route.")
	routes := make([]string, 0, len(hist))
	for r := range hist {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	for _, r := range routes {
		h := hist[r]
		cum := int64(0)
		for i, ub := range m.buckets {
			cum += h.counts[i]
			w.printf("agent_tag_gateway_request_duration_seconds_bucket{route=%s,le=%s} %d\n", quote(r), quote(num(ub)), cum)
		}
		w.printf("agent_tag_gateway_request_duration_seconds_bucket{route=%s,le=\"+Inf\"} %d\n", quote(r), h.n)
		w.printf("agent_tag_gateway_request_duration_seconds_sum{route=%s} %s\n", quote(r), num(h.sum))
		w.printf("agent_tag_gateway_request_duration_seconds_count{route=%s} %d\n", quote(r), h.n)
	}

	header("agent_tag_gateway_verification_failures_total", "counter", "Requests whose proof failed verification, by reason (also counted in observe mode).")
	reasons := make([]string, 0, len(failures))
	for r := range failures {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	for _, r := range reasons {
		w.printf("agent_tag_gateway_verification_failures_total{reason=%s} %d\n", quote(r), failures[r])
	}

	header("agent_tag_gateway_policy_denials_total", "counter", "Requests the policy denies, by rule and reason; enforced is false in observe mode.")
	dk := make([][3]string, 0, len(denials))
	for k := range denials {
		dk = append(dk, k)
	}
	sort.Slice(dk, func(i, j int) bool { return less(dk[i][:], dk[j][:]) })
	for _, k := range dk {
		w.printf("agent_tag_gateway_policy_denials_total{rule=%s,reason=%s,enforced=%s} %d\n", quote(k[0]), quote(k[1]), quote(k[2]), denials[k])
	}

	header("agent_tag_gateway_denials_total", "counter", "Requests the gateway refused or could not serve, by the reason of the Agent-Tag-Deny-Reason field.")
	for _, r := range sortedKeys(refused) {
		w.printf("agent_tag_gateway_denials_total{reason=%s} %d\n", quote(r), refused[r])
	}

	header("agent_tag_gateway_quota_denials_total", "counter", "Requests that used up a quota, by rule and limit (requests or tokens); enforced is false in observe mode.")
	qk := make([][3]string, 0, len(qdenials))
	for k := range qdenials {
		qk = append(qk, k)
	}
	sort.Slice(qk, func(i, j int) bool { return less(qk[i][:], qk[j][:]) })
	for _, k := range qk {
		w.printf("agent_tag_gateway_quota_denials_total{rule=%s,limit=%s,enforced=%s} %d\n", quote(k[0]), quote(k[1]), quote(k[2]), qdenials[k])
	}

	header("agent_tag_gateway_tokens_total", "counter", "Model tokens read from the usage objects of responses to requests a token quota applies to, by owner and direction.")
	tk := make([][2]string, 0, len(tokens))
	for k := range tokens {
		tk = append(tk, k)
	}
	sort.Slice(tk, func(i, j int) bool { return less(tk[i][:], tk[j][:]) })
	for _, k := range tk {
		w.printf("agent_tag_gateway_tokens_total{owner=%s,direction=%s} %d\n", quote(k[0]), quote(k[1]), tokens[k])
	}

	header("agent_tag_gateway_usage_unknown_total", "counter", "Successful responses to metered requests whose usage could not be read (a stream without a usage event, a compressed or oversized body), by route.")
	for _, r := range sortedKeys(unknown) {
		w.printf("agent_tag_gateway_usage_unknown_total{route=%s} %d\n", quote(r), unknown[r])
	}

	header("agent_tag_gateway_upstream_identity_total", "counter", "Requests that carried the verified identity upstream, by way (header, body or header,body).")
	for _, r := range sortedKeys(identity) {
		w.printf("agent_tag_gateway_upstream_identity_total{via=%s} %d\n", quote(r), identity[r])
	}

	header("agent_tag_gateway_request_bytes_total", "counter", "Request body bytes read.")
	w.printf("agent_tag_gateway_request_bytes_total %d\n", m.reqBytes.Load())
	header("agent_tag_gateway_response_bytes_total", "counter", "Response body bytes written to clients.")
	w.printf("agent_tag_gateway_response_bytes_total %d\n", m.respBytes.Load())
	header("agent_tag_gateway_requests_in_flight", "gauge", "Requests being served now.")
	w.printf("agent_tag_gateway_requests_in_flight %d\n", m.inFlight.Load())

	header("agent_tag_gateway_reloads_total", "counter", "Reloads of the trust, the policy and the log file, by trigger and result.")
	rk := make([][2]string, 0, len(reloads))
	for k := range reloads {
		rk = append(rk, k)
	}
	sort.Slice(rk, func(i, j int) bool { return less(rk[i][:], rk[j][:]) })
	for _, k := range rk {
		w.printf("agent_tag_gateway_reloads_total{trigger=%s,result=%s} %d\n", quote(k[0]), quote(k[1]), reloads[k])
	}

	header("agent_tag_gateway_trust_loaded", "gauge", "1 when the last load of the trust succeeded; 0 when proofs are refused as verifier-unavailable.")
	w.printf("agent_tag_gateway_trust_loaded %d\n", m.trustOK.Load())
	header("agent_tag_gateway_trust_last_success_timestamp_seconds", "gauge", "Time of the last successful trust load.")
	w.printf("agent_tag_gateway_trust_last_success_timestamp_seconds %d\n", m.trustTime.Load())
	header("agent_tag_gateway_policy_rules", "gauge", "Rules (allow and deny) of the loaded policy; 0 without one.")
	w.printf("agent_tag_gateway_policy_rules %d\n", m.policyN.Load())
	header("agent_tag_gateway_quota_rules", "gauge", "Quota rules of the loaded policy; 0 without any.")
	w.printf("agent_tag_gateway_quota_rules %d\n", m.quotaN.Load())
	header("agent_tag_gateway_policy_last_success_timestamp_seconds", "gauge", "Time of the last successful policy load; 0 without a policy.")
	w.printf("agent_tag_gateway_policy_last_success_timestamp_seconds %d\n", m.policyTime.Load())

	header("agent_tag_gateway_log_write_errors_total", "counter", "Failed writes of the JSON log.")
	w.printf("agent_tag_gateway_log_write_errors_total %d\n", m.logErrors.Load())
	header("agent_tag_gateway_log_rotations_total", "counter", "Rotations of the log file by size.")
	w.printf("agent_tag_gateway_log_rotations_total %d\n", m.rotations.Load())
}

func sortedKeys(m map[string]int64) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func less(a, b []string) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// quote writes a label value: backslash, double quote and newline escaped,
// other bytes as they are (the format is UTF-8).
func quote(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := range len(s) {
		switch c := s[i]; c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// num formats a sample value.
func num(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "+Inf"
	case math.IsInf(f, -1):
		return "-Inf"
	case math.IsNaN(f):
		return "NaN"
	case f == math.Trunc(f) && math.Abs(f) < 1e15: // whole numbers without an exponent
		return strconv.FormatInt(int64(f), 10)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// multiLogger sends each record to several loggers.
type multiLogger []Logger

// MultiLogger returns a Logger that passes every record to each of loggers,
// in order. Nil loggers are skipped.
func MultiLogger(loggers ...Logger) Logger {
	var out multiLogger
	for _, l := range loggers {
		if l != nil {
			out = append(out, l)
		}
	}
	if len(out) == 1 {
		return out[0]
	}
	return out
}

func (m multiLogger) Log(rec LogRecord) {
	for _, l := range m {
		l.Log(rec)
	}
}
