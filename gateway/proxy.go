package gateway

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"time"
)

// ProxyConfig configures a Proxy. Only Verifier is required.
type ProxyConfig struct {
	// Verifier checks every request.
	Verifier *Verifier
	// Routes map path prefixes to upstreams (DefaultRoutes when empty).
	Routes []Route
	// Mode is ModeObserve (default) or ModeRequire.
	Mode string
	// MaxBody caps the request body (DefaultMaxBody when 0); larger requests
	// get 413.
	MaxBody int64
	// Policy, when set and holding a policy, decides which owners, agents
	// and purposes may use which routes (see Policy). Only requests with a
	// valid proof are evaluated.
	Policy *PolicyStore
	// UpstreamIdentity, when on, tells the upstream who the verified agent
	// is: by request fields, by the end-user field of the body, or both.
	// Requests without a valid proof get neither.
	UpstreamIdentity UpstreamIdentity
	// Approvals, when set, is where the approvals of the policy's
	// require_approval rules are looked up (see Approvals).
	Approvals *Approvals
	// Halt, when set, is asked for every request whether an emergency halt
	// order covers it; a request it covers is refused with 503 (HaltFunc).
	Halt HaltFunc
	// Signals, when set, is asked for every request of a tagged agent whether a
	// Shared Signals event that was received revokes it; a request it covers
	// is refused with 403 (SignalFunc).
	Signals SignalFunc
	// Log receives one record per request (none when nil).
	Log Logger
	// Hostname is the gateway's name in log records (default os.Hostname).
	Hostname string
	// SessionHeaders are the request fields read for session_id
	// (DefaultSessionHeaders when empty).
	SessionHeaders []string
	// Transport sends requests upstream. Nil uses NewTransport(). A custom
	// transport must not decode responses (DisableCompression).
	Transport http.RoundTripper
	// Now is the clock (default time.Now), for tests.
	Now func() time.Time
}

// Proxy is the gateway's reverse proxy: an http.Handler that verifies a
// request, then forwards it to the upstream of its route.
//
// In observe mode every request is forwarded and the verdict is logged. In
// require mode an untagged request gets 401 (with Accept-Signature), a
// claim-invalid one 403, and 503 when the gateway cannot decide (nonce cache
// full, trust unavailable); the body is a JSON error that Anthropic and
// OpenAI clients show. A request that matches no route gets 404, one over the
// body cap 413, an upstream that cannot be reached 502; each is logged.
type Proxy struct {
	base
	routes    []Route
	transport http.RoundTripper
}

// NewProxy checks the configuration and returns the proxy.
func NewProxy(cfg ProxyConfig) (*Proxy, error) {
	b, err := newBase(cfg.Verifier, cfg.Mode, false, cfg.MaxBody, cfg.Log, cfg.Hostname, cfg.SessionHeaders, cfg.Now)
	if err != nil {
		return nil, err
	}
	routes := cfg.Routes
	if len(routes) == 0 {
		routes = DefaultRoutes()
	}
	for _, r := range routes {
		if err := r.check(); err != nil {
			return nil, err
		}
		if r.Prefix == "" || r.Prefix[0] != '/' || r.Prefix[len(r.Prefix)-1] != '/' {
			return nil, errors.New("gateway: route prefixes must start and end with \"/\": " + r.Prefix)
		}
	}
	b.policy, b.identity, b.approvals, b.halt, b.signals = cfg.Policy, cfg.UpstreamIdentity, cfg.Approvals, cfg.Halt, cfg.Signals
	p := &Proxy{base: b, routes: sortRoutes(routes), transport: cfg.Transport}
	if p.transport == nil {
		p.transport = NewTransport()
	}
	return p, nil
}

// NewTransport returns the transport a Proxy uses by default: HTTP/2
// allowed, the proxy settings of the environment honoured, TLS 1.2 or newer,
// and DisableCompression set, so that no Accept-Encoding is added and no
// response is decoded on the way through.
func NewTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:   10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   32,
		ExpectContinueTimeout: time.Second,
	}
}

// ServeHTTP implements http.Handler.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := p.now()
	sw := &statusWriter{ResponseWriter: w}
	rec := p.record(r, start)
	rec.Decision = DecisionError
	var reqBytes int64
	defer func() {
		rec.Status, rec.ResponseBytes, rec.RequestBytes = sw.status, sw.n, reqBytes
		rec.DurationMS = p.now().Sub(start).Milliseconds()
		p.log.Log(*rec)
	}()

	body, tooLarge, err := p.readBody(sw, r)
	switch {
	case tooLarge:
		refuseError(sw, rec, http.StatusRequestEntityTooLarge, "invalid_request_error", "body-too-large", "the request body is larger than the limit of "+byteSize(p.maxBody))
		return
	case err != nil:
		refuseError(sw, rec, http.StatusBadRequest, "invalid_request_error", "body-unreadable", "the request body could not be read")
		return
	}
	reqBytes = int64(len(body))

	res := p.verifier.Verify(r, body, start)
	rec.setResult(res)
	if d := p.applyHalt(rec, res); d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}
	if d := p.applySignal(rec, res); d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}

	route, rest, ok := MatchRoute(p.routes, r.URL.EscapedPath())
	switch {
	case !ok:
		refuseError(sw, rec, http.StatusNotFound, "not_found_error", "no-route", "no route for "+r.URL.Path)
		return
	case hasDotSegment(rest):
		refuseError(sw, rec, http.StatusBadRequest, "invalid_request_error", "bad-path", "the request path has a . or .. segment")
		return
	}
	rec.Route, rec.Upstream = route.Prefix, route.Upstream.String()

	if p.require && !res.OK() {
		rec.Decision = DecisionRejected
		refuseVerification(sw, rec, res)
		return
	}
	if d := p.applyReceipt(rec, res, r.URL.Path); d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}
	if d := p.applyScope(rec, res, &route, r.URL.Path); d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}
	if d := p.applyPolicy(rec, res, r.URL.Path); d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}
	if d := p.applyAuthZEN(rec, res, &route, r, r.URL.Path); d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}
	if d := p.applyApproval(rec, res, r, r.URL.Path); d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}
	check, d := p.applyQuota(rec, res, r.URL.Path, start)
	if d != nil {
		rec.Decision = DecisionRejected
		refuse(sw, rec, *d)
		return
	}
	target, err := route.target(rest, r.URL.RawQuery)
	if err != nil {
		refuseError(sw, rec, http.StatusBadRequest, "invalid_request_error", "bad-path", "the request path cannot be forwarded")
		return
	}

	// The identity of a verified request goes upstream after the proof is
	// checked. The signed digest covers the body the client sent, which the
	// gateway has read; the rewrite changes only what is forwarded.
	var viaHeader, viaBody bool
	if res.OK() && p.identity.On() {
		viaHeader = p.identity.Header
		if p.identity.Body {
			if nb, changed := identityBody(r, body, res.TagID); changed {
				body, viaBody = nb, true
			}
		}
		rec.UpstreamIdentity = p.identity.via(viaHeader, viaBody)
	}

	out := r.Clone(r.Context())
	out.Body, out.ContentLength, out.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	if len(body) == 0 {
		out.Body = http.NoBody
	}
	rec.Decision = DecisionForwarded
	metered := check.Metered()
	var tap *usageTap
	(&httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL = target
			pr.Out.Host = target.Host
			stripProof(pr.Out.Header)
			pr.Out.Header.Del("Expect")
			if viaHeader {
				setIdentityHeaders(pr.Out.Header, res)
			}
			if metered { // the usage object can be read only from a response that is not compressed
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			if metered {
				tap = newUsageTap(resp, func(n int64) { p.limiter.Charge(check, n, p.now()) })
			}
			return nil
		},
		Transport:     p.transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			rec.Decision = DecisionError
			rec.DenyReason = DenyUpstream
			writeError(w, http.StatusBadGateway, "api_error", DenyUpstream, "the upstream could not be reached")
		},
	}).ServeHTTP(sw, out)
	if metered {
		p.finishUsage(rec, check, tap)
	}
}

// finishUsage records the usage of a response that has been sent in the log
// record. Its tokens were added to the budgets of the request while it was
// read.
func (b *base) finishUsage(rec *LogRecord, c *QuotaCheck, tap *usageTap) {
	if tap == nil { // not a successful response: no tokens were billed that could be read
		return
	}
	u, ok := tap.Result()
	if !ok {
		rec.Usage = UsageUnknown
		return
	}
	rec.Usage, rec.TokensIn, rec.TokensOut = UsageRead, u.In, u.Out
	rec.QuotaUse = c.Uses // the tokens were charged as they were read
}

// byteSize formats a byte count for a message.
func byteSize(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return strconv.FormatInt(n>>20, 10) + " MiB"
	case n >= 1<<10 && n%(1<<10) == 0:
		return strconv.FormatInt(n>>10, 10) + " KiB"
	}
	return strconv.FormatInt(n, 10) + " bytes"
}
