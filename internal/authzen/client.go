package authzen

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/audit"
)

// Limits of what a PEP sends and reads.
const (
	maxRequestBytes  = 256 << 10
	maxResponseBytes = 1 << 20
)

// States of an Outcome, as recorded in the action log and the gateway log.
const (
	StateAllow = "allow" // the PDP permitted
	StateDeny  = "deny"  // the PDP denied
	StateError = "error" // the PDP could not be asked or its answer was not a decision
)

// Outcome is what asking the PDP came to.
type Outcome struct {
	// Allowed is what the PEP does: the PDP's decision, or, when the PDP
	// could not answer, what on_error says.
	Allowed bool
	// Decision is the PDP's answer; nil when it could not answer.
	Decision *Decision
	// Reason is the PDP's context.reason (see Decision.Reason); for a failure
	// the text of the error.
	Reason string
	// Cached says the decision came from the cache, not from the PDP.
	Cached bool
	// Err is set when the PDP could not be asked or answered with something
	// that is not a decision; Allowed then follows on_error.
	Err error
}

// State is StateAllow, StateDeny or StateError.
func (o Outcome) State() string {
	switch {
	case o.Err != nil:
		return StateError
	case o.Decision != nil && o.Decision.Decision:
		return StateAllow
	}
	return StateDeny
}

// Client is a PEP: it asks one PDP.
type Client struct {
	cfg   Config
	http  *http.Client
	cache Cache
	now   func() time.Time
}

// Option configures a Client.
type Option func(*Client)

// WithCache sets where decisions are kept for Config.CacheTTL. The default is
// a cache in memory, which a long-running PEP (the gateway) wants and a hook,
// which runs once per tool call, does not benefit from (see FileCache).
func WithCache(c Cache) Option { return func(cl *Client) { cl.cache = c } }

// WithHTTPClient sets the HTTP client (tests, a proxy or a client certificate).
func WithHTTPClient(h *http.Client) Option { return func(cl *Client) { cl.http = h } }

// WithClock sets the time source of the cache.
func WithClock(now func() time.Time) Option { return func(cl *Client) { cl.now = now } }

// NewClient returns a client for a normalized configuration.
func NewClient(cfg Config, opts ...Option) (*Client, error) {
	if err := cfg.Normalize(); err != nil {
		return nil, err
	}
	c := &Client{cfg: cfg, now: time.Now}
	for _, o := range opts {
		o(c)
	}
	if c.http == nil {
		c.http = &http.Client{}
	}
	// A PDP that answers with a redirect is misconfigured, and following it
	// would send the request (and the bearer token) somewhere else.
	hc := *c.http
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	c.http = &hc
	if c.cache == nil && cfg.CacheTTL > 0 {
		c.cache = NewMemCache(0)
	}
	return c, nil
}

// Config returns the configuration of the client.
func (c *Client) Config() Config { return c.cfg }

// Evaluate asks the PDP about one request. It never returns an error: a PDP
// that cannot answer is an Outcome with Err set and Allowed following
// on_error.
func (c *Client) Evaluate(ctx context.Context, r Request) Outcome {
	if err := r.Validate(); err != nil {
		return c.failed(err)
	}
	key, err := c.key(r)
	if err != nil {
		return c.failed(err)
	}
	if d, ok := c.lookup(key); ok {
		return decided(d, true)
	}
	body, err := json.Marshal(r)
	if err != nil {
		return c.failed(err)
	}
	var raw struct {
		Decision *bool          `json:"decision"`
		Context  map[string]any `json:"context"`
	}
	if err := c.post(ctx, PathEvaluation, body, &raw); err != nil {
		return c.failed(err)
	}
	if raw.Decision == nil {
		return c.failed(errors.New("the PDP's answer has no decision"))
	}
	d := Decision{Decision: *raw.Decision, Context: raw.Context}
	c.store(key, d)
	return decided(d, false)
}

// EvaluateMany asks the PDP about several requests in one Access Evaluations
// call (execute_all semantics). Answers the cache holds are not asked again.
// The outcomes are in the order of the requests.
func (c *Client) EvaluateMany(ctx context.Context, rs []Request) []Outcome {
	out := make([]Outcome, len(rs))
	keys := make([]string, len(rs))
	var ask []int
	for i, r := range rs {
		if err := r.Validate(); err != nil {
			out[i] = c.failed(err)
			continue
		}
		key, err := c.key(r)
		if err != nil {
			out[i] = c.failed(err)
			continue
		}
		keys[i] = key
		if d, ok := c.lookup(key); ok {
			out[i] = decided(d, true)
			continue
		}
		ask = append(ask, i)
	}
	if len(ask) == 0 {
		return out
	}
	req := Evaluations{Options: map[string]any{"evaluations_semantic": SemanticExecuteAll}}
	for _, i := range ask {
		req.Evaluations = append(req.Evaluations, rs[i])
	}
	body, err := json.Marshal(req)
	var raw struct {
		Evaluations []struct {
			Decision *bool          `json:"decision"`
			Context  map[string]any `json:"context"`
		} `json:"evaluations"`
	}
	if err == nil {
		err = c.post(ctx, PathEvaluations, body, &raw)
	}
	if err == nil && len(raw.Evaluations) != len(ask) {
		err = fmt.Errorf("the PDP answered %d evaluations to %d", len(raw.Evaluations), len(ask))
	}
	for n, i := range ask {
		if err != nil {
			out[i] = c.failed(err)
			continue
		}
		e := raw.Evaluations[n]
		if e.Decision == nil {
			out[i] = c.failed(errors.New("an evaluation of the PDP's answer has no decision"))
			continue
		}
		d := Decision{Decision: *e.Decision, Context: e.Context}
		c.store(keys[i], d)
		out[i] = decided(d, false)
	}
	return out
}

func decided(d Decision, cached bool) Outcome {
	return Outcome{Allowed: d.Decision, Decision: &d, Reason: d.Reason(), Cached: cached}
}

// failed is the outcome of a PDP that could not answer: on_error decides.
func (c *Client) failed(err error) Outcome {
	msg, _ := audit.Clean(err.Error(), audit.MaxSummary)
	return Outcome{Allowed: c.cfg.OnError == OnErrorAllow, Reason: msg, Err: err}
}

func (c *Client) lookup(key string) (Decision, bool) {
	if c.cache == nil || c.cfg.CacheTTL <= 0 {
		return Decision{}, false
	}
	return c.cache.Get(key, c.now())
}

func (c *Client) store(key string, d Decision) {
	if c.cache != nil && c.cfg.CacheTTL > 0 {
		c.cache.Put(key, d, c.now().Add(time.Duration(c.cfg.CacheTTL)))
	}
}

// Key is the cache key of a request: the SHA-256 of its canonical JSON, so two
// requests share a decision only when every member of them is equal (object
// members are written in key order).
func Key(r Request) (string, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// key is the cache key of a request for this PDP: a decision of one PDP is
// never read back as the decision of another.
func (c *Client) key(r Request) (string, error) {
	k, err := Key(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(c.cfg.Endpoint("") + "\n" + k))
	return hex.EncodeToString(sum[:]), nil
}

// post sends one request to an endpoint and decodes the answer into out.
func (c *Client) post(ctx context.Context, path string, body []byte, out any) error {
	if len(body) > maxRequestBytes {
		return fmt.Errorf("the request is larger than %d bytes", maxRequestBytes)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.cfg.Timeout))
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.Endpoint(path), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	id := requestID()
	req.Header.Set("X-Request-ID", id)
	if t := c.cfg.Token(); t != "" {
		req.Header.Set("Authorization", "Bearer "+t)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue interface{ Timeout() bool }
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ue) && ue.Timeout()) {
			return fmt.Errorf("the PDP did not answer within %s", time.Duration(c.cfg.Timeout))
		}
		return fmt.Errorf("the PDP cannot be reached: %s", strings.TrimSpace(errText(err)))
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return fmt.Errorf("the PDP's answer cannot be read: %s", errText(err))
	}
	if len(data) > maxResponseBytes {
		return fmt.Errorf("the PDP's answer is larger than %d bytes", maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		// The spec's errors (400, 401, 403, 500) carry a message string.
		return fmt.Errorf("the PDP answered %d: %s", resp.StatusCode, firstLine(string(data)))
	}
	if got := resp.Header.Get("X-Request-ID"); got != "" && got != id {
		return errors.New("the PDP's X-Request-ID is not the one that was sent")
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("the PDP's answer is not a JSON object: %s", errText(err))
	}
	return nil
}

func requestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// errText drops the URL a net/http error repeats (it can name the PDP's path).
func errText(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err.Error()
	}
	return err.Error()
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
