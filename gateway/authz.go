package gateway

import (
	"errors"
	"net/http"
	"strings"
	"time"
)

// HeadersToRemove is the value of the x-envoy-auth-headers-to-remove field
// an allowing Authz answer carries: Envoy removes these request fields before
// it forwards the request upstream.
var HeadersToRemove = strings.Join(ProofFields, ", ")

// headersToRemove is the list an Authz answers with. With the verified
// identity in the answer (UpstreamIdentity.Header) it leaves out
// agent-tag-launch: the answer sets that field to the launch id, and Envoy
// applies the removals after it sets headers, which would remove the
// identity again. A front proxy that copies the field replaces the launch
// certificate of the request with it.
func (b *base) headersToRemove() string {
	if !b.identity.Header {
		return HeadersToRemove
	}
	var keep []string
	for _, f := range ProofFields {
		if f != "agent-tag-launch" {
			keep = append(keep, f)
		}
	}
	return strings.Join(keep, ", ")
}

// AuthzConfig configures an Authz handler. Only Verifier is required.
type AuthzConfig struct {
	// Verifier checks every request. Set VerifierOptions.PublicURL to the
	// URL clients sign for; without it the host is the Host field of the
	// check request and the scheme comes from TrustForwarded or is http.
	Verifier *Verifier
	// Mode is ModeObserve (default; every request is allowed and logged) or
	// ModeRequire (untagged and invalid requests are denied).
	Mode string
	// Prefix is removed from the start of the path of each check request:
	// the path_prefix an Envoy ext_authz http_service adds in front of the
	// original path.
	Prefix string
	// TrustForwarded reads the scheme of the target URI from the
	// X-Forwarded-Proto field when PublicURL is not set. Enable it only
	// when the front proxy sets that field itself.
	TrustForwarded bool
	// MaxBody caps the request body (DefaultMaxBody when 0); larger ones
	// are denied with 413.
	MaxBody int64
	// Policy is as in ProxyConfig; the routes of its rules match the start of
	// the original request path (after Prefix).
	Policy *PolicyStore
	// UpstreamIdentity.Header adds the Agent-Tag-Verified-Owner,
	// Agent-Tag-Verified-Tag and Agent-Tag-Launch fields to the 200 answer
	// of a request with a valid proof, for the front proxy to pass on. Body
	// is not possible here: the front proxy forwards the body itself.
	UpstreamIdentity UpstreamIdentity
	// Approvals is as in ProxyConfig.
	Approvals *Approvals
	// Halt is as in ProxyConfig.
	Halt HaltFunc
	// Signals is as in ProxyConfig.
	Signals SignalFunc
	// Log, Hostname, SessionHeaders and Now are as in ProxyConfig.
	Log            Logger
	Hostname       string
	SessionHeaders []string
	Now            func() time.Time
}

// Authz is the gateway as an authorization service for a front proxy that
// forwards the traffic itself (Envoy ext_authz with an http_service, or a
// LiteLLM custom auth hook). Every request it receives is treated as the
// original request: its method, its path after Prefix, its query, its Host
// and its fields, and its body. It answers 200 to allow, with a
// x-envoy-auth-headers-to-remove field that lists the proof fields, or, to
// deny, the status and JSON error body that Proxy uses in require mode.
type Authz struct {
	base
	prefix  string
	forward bool
}

// NewAuthz checks the configuration and returns the handler.
func NewAuthz(cfg AuthzConfig) (*Authz, error) {
	b, err := newBase(cfg.Verifier, cfg.Mode, true, cfg.MaxBody, cfg.Log, cfg.Hostname, cfg.SessionHeaders, cfg.Now)
	if err != nil {
		return nil, err
	}
	if cfg.UpstreamIdentity.Body {
		return nil, errors.New("gateway: the authz endpoint cannot rewrite the body (the front proxy forwards it); use UpstreamIdentity.Header")
	}
	b.policy, b.identity, b.approvals, b.halt, b.signals = cfg.Policy, cfg.UpstreamIdentity, cfg.Approvals, cfg.Halt, cfg.Signals
	return &Authz{base: b, prefix: cfg.Prefix, forward: cfg.TrustForwarded}, nil
}

// ServeHTTP implements http.Handler.
func (a *Authz) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := a.now()
	sw := &statusWriter{ResponseWriter: w}
	rec := a.record(r, start)
	rec.Decision = DecisionError
	var reqBytes int64
	defer func() {
		rec.Status, rec.ResponseBytes, rec.RequestBytes = sw.status, sw.n, reqBytes
		rec.DurationMS = a.now().Sub(start).Milliseconds()
		a.log.Log(*rec)
	}()

	body, tooLarge, err := a.readBody(sw, r)
	switch {
	case tooLarge:
		rec.Decision = DecisionDenied
		refuseError(sw, rec, http.StatusRequestEntityTooLarge, "invalid_request_error", "body-too-large", "the request body is larger than the limit of "+byteSize(a.maxBody))
		return
	case err != nil:
		rec.Decision = DecisionDenied
		refuseError(sw, rec, http.StatusBadRequest, "invalid_request_error", "body-unreadable", "the request body could not be read")
		return
	}
	reqBytes = int64(len(body))

	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	if a.prefix != "" {
		rest, ok := strings.CutPrefix(uri, a.prefix)
		if !ok || !strings.HasPrefix(rest, "/") {
			rec.Decision = DecisionDenied
			refuseError(sw, rec, http.StatusBadRequest, "invalid_request_error", "bad-path", "the check request path does not start with "+a.prefix)
			return
		}
		uri = rest
	}
	orig := r.Clone(r.Context())
	orig.RequestURI = uri
	scheme := ""
	if a.forward {
		if s := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))); s == "http" || s == "https" {
			scheme = s
		}
	}
	res := a.verifier.verify(orig, body, start, scheme)
	rec.setResult(res)
	rec.Path = pathOf(uri)

	if d := a.applyHalt(rec, res); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}
	if d := a.applySignal(rec, res); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}

	if a.require && !res.OK() {
		rec.Decision = DecisionDenied
		refuseVerification(sw, rec, res)
		return
	}
	if d := a.applyReceipt(rec, res, rec.Path); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}
	if d := a.applyScope(rec, res, nil, rec.Path); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}
	// A policy matches path prefixes, and the front proxy may not normalize
	// the path before it forwards: a path with a . or .. segment cannot be
	// matched, so the policy denies it.
	if a.policy.Load() != nil && res.OK() && hasDotSegment(rec.Path) {
		rec.Policy, rec.PolicyReason = PolicyDeny, "the request path has a . or .. segment"
		if a.require {
			rec.Decision = DecisionDenied
			refuseError(sw, rec, http.StatusBadRequest, "invalid_request_error", "bad-path", "the request path has a . or .. segment")
			return
		}
	} else if d := a.applyPolicy(rec, res, rec.Path); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}
	if d := a.applyAuthZEN(rec, res, nil, orig, rec.Path); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}
	if d := a.applyApproval(rec, res, orig, rec.Path); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}
	// The endpoint sees the request, not the response: it limits requests
	// per minute, and a token budget is never charged.
	if _, d := a.applyQuota(rec, res, rec.Path, start); d != nil {
		rec.Decision = DecisionDenied
		refuse(sw, rec, *d)
		return
	}
	rec.Decision = DecisionAllowed
	sw.Header().Set("x-envoy-auth-headers-to-remove", a.headersToRemove())
	if res.OK() && a.identity.Header {
		setIdentityHeaders(sw.Header(), res)
		rec.UpstreamIdentity = a.identity.via(true, false)
	}
	sw.WriteHeader(http.StatusOK)
}

// pathOf returns a request-target without its query.
func pathOf(uri string) string {
	p, _, _ := strings.Cut(uri, "?")
	return p
}
