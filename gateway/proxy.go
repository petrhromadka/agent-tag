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
	b.policy = cfg.Policy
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
		writeError(sw, http.StatusRequestEntityTooLarge, "invalid_request_error", "body-too-large", "the request body is larger than the limit of "+byteSize(p.maxBody))
		return
	case err != nil:
		writeError(sw, http.StatusBadRequest, "invalid_request_error", "body-unreadable", "the request body could not be read")
		return
	}
	reqBytes = int64(len(body))

	res := p.verifier.Verify(r, body, start)
	rec.setResult(res)

	route, rest, ok := MatchRoute(p.routes, r.URL.EscapedPath())
	switch {
	case !ok:
		writeError(sw, http.StatusNotFound, "not_found_error", "no-route", "no route for "+r.URL.Path)
		return
	case hasDotSegment(rest):
		writeError(sw, http.StatusBadRequest, "invalid_request_error", "bad-path", "the request path has a . or .. segment")
		return
	}
	rec.Route, rec.Upstream = route.Prefix, route.Upstream.String()

	if p.require && !res.OK() {
		rec.Decision = DecisionRejected
		writeRefusal(sw, res)
		return
	}
	if p.applyPolicy(rec, res, r.URL.Path) {
		rec.Decision = DecisionRejected
		writePolicyDenied(sw, rec)
		return
	}
	target, err := route.target(rest, r.URL.RawQuery)
	if err != nil {
		writeError(sw, http.StatusBadRequest, "invalid_request_error", "bad-path", "the request path cannot be forwarded")
		return
	}

	out := r.Clone(r.Context())
	out.Body, out.ContentLength, out.TransferEncoding = io.NopCloser(bytes.NewReader(body)), int64(len(body)), nil
	if len(body) == 0 {
		out.Body = http.NoBody
	}
	rec.Decision = DecisionForwarded
	(&httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL = target
			pr.Out.Host = target.Host
			stripProof(pr.Out.Header)
			pr.Out.Header.Del("Expect")
		},
		Transport:     p.transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			rec.Decision = DecisionError
			writeError(w, http.StatusBadGateway, "api_error", "upstream-error", "the upstream could not be reached")
		},
	}).ServeHTTP(sw, out)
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
