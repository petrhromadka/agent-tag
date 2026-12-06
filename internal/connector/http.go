package connector

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Defaults of a Client.
const (
	// DefaultAttempts is how often a request is sent before its error is
	// returned: the first try and the retries after 429, 502, 503, 504 and
	// network errors.
	DefaultAttempts = 8
	// DefaultMaxWait caps one wait. A server that asks for a longer wait
	// (Retry-After) is not retried; the error says how long it asked for.
	DefaultMaxWait = 15 * time.Minute
	// DefaultMaxBody caps a response body.
	DefaultMaxBody = 512 << 20
	// requestTimeout bounds one request, including the time the server takes
	// to run a query.
	requestTimeout = 10 * time.Minute
	// firstBackoff is the first wait when the server names none; it doubles
	// on every retry, up to maxBackoff.
	firstBackoff = time.Second
	maxBackoff   = 2 * time.Minute
)

// TLS holds the transport options a connector's configuration may set.
type TLS struct {
	// CAFile is a PEM file of certificate authorities to trust in addition to
	// the system's, for servers with a private CA (a Wazuh or Elasticsearch
	// installation's own root-ca.pem). There is no option to skip
	// verification.
	CAFile string `json:"ca_file,omitempty"`
}

// Client sends HTTP requests for connectors: it retries rate limits and
// transient failures with back-off (honouring Retry-After), refreshes an
// expired token once, caps response sizes, and keeps secrets out of its
// errors (URLs lose their query and credentials, bodies are redacted).
type Client struct {
	HTTP        *http.Client
	UserAgent   string
	MaxAttempts int
	MaxWait     time.Duration
	MaxBody     int64
	// Sleep waits between attempts; tests replace it to record the waits.
	Sleep func(ctx context.Context, d time.Duration) error
	// Logf reports retries; nil is quiet.
	Logf     func(format string, args ...any)
	Redactor *Redactor
}

// Auth authenticates requests.
type Auth interface {
	// Apply sets the request's credentials, fetching a token when needed.
	Apply(ctx context.Context, h http.Header) error
	// Invalidate drops a cached token after the server rejected it (401), so
	// the next Apply fetches a new one.
	Invalidate()
}

// Request is one HTTP request. The body is bytes so the request can be sent
// again.
type Request struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
	Auth   Auth
	// Idempotent marks a POST that is safe to send again after a network
	// error (a search). GET, HEAD, PUT and DELETE always are; any request is
	// retried after 429, 502, 503 and 504, which the server did not act on.
	Idempotent bool
	// Retry5xx also retries a 500 and every other 5xx status after the
	// back-off: a sink that takes events (an HEC indexer, a collector) answers
	// a restart or an overload with them, and the batch is sent again whole.
	Retry5xx bool
	// OK lists the statuses that are not errors; empty means 2xx.
	OK []int
}

// Response is a response read whole.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// HTTPError is a response with a status the request did not accept.
type HTTPError struct {
	Method string
	URL    string // without query or credentials
	Status int
	Body   string // the start of the body, on one line, redacted
	// RetryAfter is the wait the server asked for, when it named one.
	RetryAfter time.Duration
}

func (e *HTTPError) Error() string {
	msg := fmt.Sprintf("%s %s: HTTP %d %s", e.Method, e.URL, e.Status, http.StatusText(e.Status))
	if e.Body != "" {
		msg += ": " + e.Body
	}
	return msg
}

// StatusOf returns the HTTP status of an *HTTPError in err's chain, or 0.
func StatusOf(err error) int {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

// NewClient returns a client with the defaults, trusting the CA file of tls
// in addition to the system roots. transport, when not nil, replaces the
// default transport (tests).
func NewClient(t TLS, dir string, transport http.RoundTripper) (*Client, error) {
	c := &Client{MaxAttempts: DefaultAttempts, MaxWait: DefaultMaxWait, MaxBody: DefaultMaxBody, Sleep: SleepContext}
	if transport == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if t.CAFile != "" {
			pem, err := os.ReadFile(resolvePath(dir, t.CAFile))
			if err != nil {
				return nil, fmt.Errorf("ca_file: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("ca_file %s: no PEM certificate in it", t.CAFile)
			}
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
		transport = tr
	}
	c.HTTP = &http.Client{Transport: transport, Timeout: requestTimeout}
	return c, nil
}

// SleepContext waits for d or until ctx is done.
func SleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// SafeURL returns a URL without its query, fragment and credentials, for
// messages: a signed upload URL carries its signature in the query.
func SafeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		if i := strings.IndexAny(raw, "?#"); i >= 0 {
			raw = raw[:i]
		}
		return raw
	}
	u.User, u.RawQuery, u.Fragment, u.ForceQuery = nil, "", "", false
	return u.String()
}

// Do sends the request and returns the response, retrying as described on
// Client. A status outside req.OK (2xx by default) is an *HTTPError.
func (c *Client) Do(ctx context.Context, req *Request) (*Response, error) {
	attempts := c.MaxAttempts
	if attempts <= 0 {
		attempts = DefaultAttempts
	}
	maxWait := c.MaxWait
	if maxWait <= 0 {
		maxWait = DefaultMaxWait
	}
	sleep := c.Sleep
	if sleep == nil {
		sleep = SleepContext
	}
	safe := SafeURL(req.URL)
	backoff := firstBackoff
	refreshed := false
	var last error
	for attempt := 1; ; attempt++ {
		resp, err := c.once(ctx, req, safe)
		if err == nil {
			return resp, nil
		}
		last = err
		if ctx.Err() != nil {
			return nil, err
		}
		var he *HTTPError
		retry, wait := false, time.Duration(0)
		switch {
		case errors.As(err, &he) && he.Status == http.StatusUnauthorized && req.Auth != nil && !refreshed:
			// An expired or revoked token: fetch a new one and try again, once.
			req.Auth.Invalidate()
			refreshed, retry = true, true
			attempt-- // a refresh is not a retry
		case errors.As(err, &he) && (retryable(he.Status) || req.Retry5xx && he.Status >= 500 && he.Status <= 599):
			retry, wait = true, he.RetryAfter
		case he == nil && (req.Idempotent || idempotent(req.Method)):
			retry = true // a network error
		}
		if !retry {
			return nil, err
		}
		if attempt >= attempts {
			return nil, fmt.Errorf("%w (gave up after %d attempts)", last, attempts)
		}
		if wait == 0 && (he == nil || he.Status != http.StatusUnauthorized) {
			wait = backoff + time.Duration(rand.Int64N(int64(backoff)/4+1)) //nolint:gosec // retry jitter needs spread, not unpredictability
			backoff = min(backoff*2, maxBackoff)
		}
		if wait > maxWait {
			return nil, fmt.Errorf("%w: the server asks to wait %s, longer than the %s this connector waits", last, wait.Round(time.Second), maxWait)
		}
		if wait > 0 {
			c.logf("%s %s: %s; retrying in %s (attempt %d of %d)", req.Method, safe, shortErr(last), wait.Round(time.Millisecond), attempt+1, attempts)
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func retryable(status int) bool {
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions:
		return true
	}
	return false
}

func shortErr(err error) string {
	var he *HTTPError
	if errors.As(err, &he) {
		return fmt.Sprintf("HTTP %d", he.Status)
	}
	return err.Error()
}

func (c *Client) logf(format string, args ...any) {
	if c.Logf != nil {
		c.Logf(format, args...)
	}
}

// CheckScheme refuses a URL that is not https, unless it is plain http to a
// loopback address (tests, a local proxy): connectors send credentials, and
// a token or password must not cross a network in clear.
func CheckScheme(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid URL %s", SafeURL(raw))
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if ip := net.ParseIP(h); (ip != nil && ip.IsLoopback()) || strings.EqualFold(h, "localhost") {
			return nil
		}
		return fmt.Errorf("%s: plain http is allowed only to a loopback address; use https", SafeURL(raw))
	}
	return fmt.Errorf("%s: want an https URL", SafeURL(raw))
}

// once sends the request one time.
func (c *Client) once(ctx context.Context, req *Request, safe string) (*Response, error) {
	if err := CheckScheme(req.URL); err != nil {
		return nil, err
	}
	var body io.Reader
	if req.Body != nil {
		body = bytes.NewReader(req.Body)
	}
	hr, err := http.NewRequestWithContext(ctx, req.Method, req.URL, body)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %v", req.Method, safe, c.Redactor.Redact(err.Error()))
	}
	for k, vs := range req.Header {
		hr.Header[k] = append([]string(nil), vs...)
	}
	if c.UserAgent != "" && hr.Header.Get("User-Agent") == "" {
		hr.Header.Set("User-Agent", c.UserAgent)
	}
	if req.Auth != nil {
		if err := req.Auth.Apply(ctx, hr.Header); err != nil {
			return nil, fmt.Errorf("%s %s: %w", req.Method, safe, err)
		}
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: requestTimeout}
	}
	resp, err := hc.Do(hr)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // url.Error prints the whole URL, query included
		}
		return nil, fmt.Errorf("%s %s: %s", req.Method, safe, c.Redactor.Redact(err.Error()))
	}
	defer resp.Body.Close()
	limit := c.MaxBody
	if limit <= 0 {
		limit = DefaultMaxBody
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%s %s: reading the response: %s", req.Method, safe, c.Redactor.Redact(err.Error()))
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%s %s: the response is larger than %d MiB; ask for less (a shorter window or a smaller page)", req.Method, safe, limit>>20)
	}
	if !accepted(resp.StatusCode, req.OK) {
		return nil, &HTTPError{
			Method: req.Method, URL: safe, Status: resp.StatusCode,
			Body:       snippet([]byte(c.Redactor.Redact(string(data)))), // redact, then cut, so no part of a secret survives the cut
			RetryAfter: RetryAfter(resp.Header, time.Now()),
		}
	}
	return &Response{Status: resp.StatusCode, Header: resp.Header, Body: data}, nil
}

func accepted(status int, ok []int) bool {
	if len(ok) == 0 {
		return status >= 200 && status < 300
	}
	for _, s := range ok {
		if s == status {
			return true
		}
	}
	return false
}

// snippet returns the start of a body on one line.
func snippet(b []byte) string {
	const limit = 512
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > limit {
		cut := limit
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "..."
	}
	return s
}

// RetryAfter reads how long a server asks to wait: Retry-After in seconds or
// as an HTTP date (RFC 9110), or CrowdStrike's X-RateLimit-RetryAfter, the
// Unix time at which the limit resets. Zero means the server named no wait.
func RetryAfter(h http.Header, now time.Time) time.Duration {
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if s, err := strconv.ParseFloat(v, 64); err == nil && s >= 0 {
			return time.Duration(s * float64(time.Second))
		}
		if t, err := http.ParseTime(v); err == nil {
			return max(t.Sub(now), time.Millisecond)
		}
	}
	if v := strings.TrimSpace(h.Get("X-RateLimit-RetryAfter")); v != "" {
		if s, err := strconv.ParseInt(v, 10, 64); err == nil && s > 0 {
			return max(time.Unix(s, 0).Sub(now), time.Millisecond)
		}
	}
	return 0
}

// Basic is HTTP basic authentication.
type Basic struct {
	User     string
	Password Secret
}

func (b Basic) Apply(_ context.Context, h http.Header) error {
	r := http.Request{Header: h}
	r.SetBasicAuth(b.User, b.Password.Reveal())
	return nil
}

func (Basic) Invalidate() {}

// HeaderAuth sets one header to a prefix and a secret, e.g. "Authorization:
// ApiKey <key>" for Elasticsearch.
type HeaderAuth struct {
	Name   string
	Prefix string
	Value  Secret
}

func (a HeaderAuth) Apply(_ context.Context, h http.Header) error {
	h.Set(a.Name, a.Prefix+a.Value.Reveal())
	return nil
}

func (HeaderAuth) Invalidate() {}
