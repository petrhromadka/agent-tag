// Package sidecar is the loopback signing reverse proxy behind
// 'agent-tag run --proxy' and 'agent-tag wrap --proxy' (spec section 14).
//
// The agent's model API base URLs point at the sidecar. Each request that
// reaches it is signed with the launch's per-launch key (RFC 9421, package
// httpsig), gets the chain of the launch (signed tag, device delegation,
// launch certificate) in header fields and is forwarded to the gateway.
// Responses, server-sent events included, pass through unchanged and
// unbuffered. The sidecar never forwards a request it could not sign.
package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/httpsig"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const (
	// DefaultListen is the listen address when Config.Listen is empty.
	DefaultListen = "127.0.0.1:0"
	// DefaultMaxBody is the request body cap when Config.MaxBody is zero.
	DefaultMaxBody int64 = 64 << 20
	// DefaultCertTTL is the lifetime of launch certificates when
	// Config.CertTTL is zero.
	DefaultCertTTL = time.Hour
	// MinCertTTL and MaxCertTTL bound Config.CertTTL.
	MinCertTTL = time.Minute
	MaxCertTTL = tag.MaxLaunchCertLifetime

	// secretBytes is the size of the per-launch path secret (128 bits).
	secretBytes = 16
	// shutdownTimeout is how long Close waits for requests in flight.
	shutdownTimeout = 2 * time.Second
)

// Config configures a Sidecar.
type Config struct {
	// Gateway is the gateway URL: https, or http to a loopback host. Its
	// path, when it has one, is a prefix of every forwarded request.
	Gateway string
	// Listen is the loopback address to listen on (DefaultListen).
	Listen string
	// CAPEM holds extra root certificates for the gateway's TLS certificate,
	// added to the system pool.
	CAPEM []byte
	// MaxBody caps the request body in bytes (DefaultMaxBody).
	MaxBody int64

	// Signer is the private key that signs launch certificates: the device
	// key, or the owner key in personal mode. It stays in memory.
	Signer ed25519.PrivateKey
	// Cert is the template of the launch certificate: Tag, LaunchID, Host,
	// Launch and, unless in personal mode, Delegation. The sidecar sets the
	// rest.
	Cert tag.LaunchCert
	// TagToken is the signed tag, DelegationToken the device delegation
	// (empty in personal mode); both travel with every request.
	TagToken, DelegationToken string
	// ReceiptTokens are the delegation receipts the launch runs under, root
	// to leaf (empty when it runs under the tag alone); they travel with
	// every request in the Agent-Tag-Receipts field, and Cert.Chain is the
	// chain hash the gateway checks them against.
	ReceiptTokens []string
	// CertTTL is the lifetime of a launch certificate (DefaultCertTTL).
	CertTTL time.Duration
	// NotAfter caps certificate expiry: the earliest of the tag's and the
	// delegation's expiry. The zero time means no cap.
	NotAfter time.Time

	// Transport carries the forwarded requests. The default honours the
	// proxy settings of the environment, has no compression handling, and
	// uses TLS 1.2 or later with the system roots plus CAPEM.
	Transport http.RoundTripper
	// Now is the clock (time.Now).
	Now func() time.Time
	// Logf receives diagnostics; nil discards them.
	Logf func(format string, args ...any)
}

// Sidecar is a running (or ready to run) signing proxy.
type Sidecar struct {
	cfg       Config
	gateway   *url.URL
	secret    []byte
	launchKey ed25519.PrivateKey
	listener  net.Listener
	server    *http.Server
	transport http.RoundTripper
	base      string

	mu      sync.Mutex // guards the certificate
	cert    string
	certIat time.Time
	certExp time.Time

	closeOnce sync.Once
	closeErr  error
}

// ParseGateway checks a gateway URL and returns it without query, fragment
// and trailing slash: https, or http to a loopback host, no credentials.
func ParseGateway(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, fmt.Errorf("invalid gateway URL %q", redact(raw))
	}
	if u.User != nil {
		return nil, errors.New("the gateway URL must not carry credentials")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !loopbackHost(u.Hostname()) {
			return nil, fmt.Errorf("%s: plain http is allowed only to a loopback host; use https", u.Redacted())
		}
	default:
		return nil, fmt.Errorf("%s: want an https URL", u.Redacted())
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment = "", false, "", ""
	u.Path, u.RawPath = strings.TrimRight(u.EscapedPath(), "/"), ""
	if u.Path != "" {
		if u.Path, err = url.PathUnescape(u.Path); err != nil {
			return nil, fmt.Errorf("invalid gateway URL path %q", u.EscapedPath())
		}
		u.RawPath = strings.TrimRight(u.EscapedPath(), "/")
	}
	return u, nil
}

// redact keeps credentials out of an error message.
func redact(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Redacted()
	}
	return "(unparsable)"
}

// CheckListen checks that addr is a host:port on a loopback address.
func CheckListen(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	if port == "" {
		return fmt.Errorf("invalid listen address %q: no port", addr)
	}
	if !loopbackHost(host) {
		return fmt.Errorf("listen address %q is not a loopback address (127.0.0.1, [::1] or localhost)", addr)
	}
	return nil
}

func loopbackHost(h string) bool {
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(h, "localhost")
}

// New validates cfg, creates the per-launch key and certificate, and binds
// the listener. The sidecar serves nothing until Start.
func New(cfg Config) (*Sidecar, error) {
	gw, err := ParseGateway(cfg.Gateway)
	if err != nil {
		return nil, err
	}
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	if err := CheckListen(cfg.Listen); err != nil {
		return nil, err
	}
	switch {
	case cfg.MaxBody < 0:
		return nil, errors.New("the body cap must not be negative")
	case cfg.MaxBody == 0:
		cfg.MaxBody = DefaultMaxBody
	}
	switch {
	case cfg.CertTTL == 0:
		cfg.CertTTL = DefaultCertTTL
	case cfg.CertTTL < MinCertTTL || cfg.CertTTL > MaxCertTTL:
		return nil, fmt.Errorf("certificate lifetime %s is outside %s to %s", cfg.CertTTL, MinCertTTL, MaxCertTTL)
	}
	if len(cfg.Signer) != ed25519.PrivateKeySize || cfg.TagToken == "" {
		return nil, errors.New("the sidecar needs a signer key and the signed tag")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Sidecar{cfg: cfg, gateway: gw, transport: cfg.Transport}
	if s.transport == nil {
		if s.transport, err = newTransport(cfg.CAPEM); err != nil {
			return nil, err
		}
	}
	secret := make([]byte, secretBytes)
	if _, err := rand.Read(secret); err != nil {
		return nil, fmt.Errorf("cannot create the path secret: %w", err)
	}
	s.secret = []byte(hex.EncodeToString(secret))
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("cannot create the launch key: %w", err)
	}
	s.launchKey = priv
	if _, err := s.certificate(pub); err != nil {
		return nil, err
	}
	if s.listener, err = (&net.ListenConfig{}).Listen(context.Background(), "tcp", cfg.Listen); err != nil {
		return nil, fmt.Errorf("cannot listen on %s: %w", cfg.Listen, err)
	}
	s.base = "http://" + s.listener.Addr().String() + "/" + string(s.secret)
	s.server = &http.Server{Handler: s, ReadHeaderTimeout: 30 * time.Second}
	return s, nil
}

// newTransport builds the transport for the gateway.
func newTransport(caPEM []byte) (*http.Transport, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if len(caPEM) > 0 {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("the CA file holds no PEM certificate")
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:   true,
		DisableCompression:  true,
		TLSClientConfig:     tlsCfg,
		TLSHandshakeTimeout: 10 * time.Second,
		MaxIdleConns:        16,
		IdleConnTimeout:     90 * time.Second,
	}, nil
}

// BaseURL returns the sidecar's base URL, "http://127.0.0.1:<port>/<secret>".
// It is a credential of the launch: keep it out of logs.
func (s *Sidecar) BaseURL() string { return s.base }

// Gateway returns the gateway URL the sidecar forwards to, without query.
func (s *Sidecar) Gateway() string { return s.gateway.String() }

// Start serves requests in the background.
func (s *Sidecar) Start() {
	go func() {
		if err := s.server.Serve(s.listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logf("sidecar stopped: %v", err)
		}
	}()
}

// Close stops the sidecar: it waits a short time for requests in flight,
// then drops them. It is safe to call more than once.
func (s *Sidecar) Close() error {
	s.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := s.server.Shutdown(ctx); err != nil {
			s.closeErr = s.server.Close()
		}
		if c, ok := s.transport.(interface{ CloseIdleConnections() }); ok {
			c.CloseIdleConnections()
		}
	})
	return s.closeErr
}

func (s *Sidecar) logf(format string, args ...any) {
	if s.cfg.Logf != nil {
		s.cfg.Logf(format, args...)
	}
}

// certificate returns the launch certificate, issuing it first (with the
// launch public key pub) or renewing it when less than a third of its
// lifetime is left. A renewal that cannot happen keeps the current
// certificate while it is still valid; when it has expired it is an error.
func (s *Sidecar) certificate(pub ed25519.PublicKey) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	if s.cert != "" && s.certExp.Sub(now) >= s.certExp.Sub(s.certIat)/3 {
		return s.cert, nil
	}
	if pub == nil {
		pub = s.launchKey.Public().(ed25519.PublicKey)
	}
	exp := now.Add(s.cfg.CertTTL)
	if !s.cfg.NotAfter.IsZero() && exp.After(s.cfg.NotAfter) {
		exp = s.cfg.NotAfter
	}
	if s.cert != "" && !exp.After(s.certExp) {
		// Nothing to gain: the tag or delegation caps the lifetime.
		if now.Before(s.certExp) {
			return s.cert, nil
		}
		return "", fmt.Errorf("the launch certificate expired at %s and cannot be renewed: the tag or its delegation ends at %s",
			s.certExp.UTC().Format(time.RFC3339), s.cfg.NotAfter.UTC().Format(time.RFC3339))
	}
	if !exp.After(now) {
		return "", fmt.Errorf("the tag or its delegation expired at %s", s.cfg.NotAfter.UTC().Format(time.RFC3339))
	}
	c := s.cfg.Cert
	c.IssuedAt, c.ExpiresAt = now.Unix(), exp.Unix()
	if c.ExpiresAt <= c.IssuedAt {
		return "", errors.New("the tag or its delegation is about to expire")
	}
	token, err := tag.SignLaunchCert(s.cfg.Signer, c, pub)
	if err != nil {
		if s.cert != "" && now.Before(s.certExp) {
			s.logf("cannot renew the launch certificate: %v", err)
			return s.cert, nil
		}
		return "", fmt.Errorf("cannot sign the launch certificate: %w", err)
	}
	s.cert, s.certIat, s.certExp = token, time.Unix(c.IssuedAt, 0), time.Unix(c.ExpiresAt, 0)
	return token, nil
}

// ServeHTTP checks the path secret, signs the request and forwards it.
func (s *Sidecar) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := s.strip(r.RequestURI)
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, status, err := s.readBody(r)
	if err != nil {
		writeError(w, status, "invalid_request_error", err.Error())
		return
	}
	out, err := s.outgoingURL(rest)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request_error", err.Error())
		return
	}
	cert, err := s.certificate(nil)
	if err != nil {
		s.logf("not forwarding: %v", err)
		writeError(w, http.StatusBadGateway, "api_error", "agent-tag sidecar: not forwarding an unsigned request: "+err.Error())
		return
	}
	// add holds the fields the sidecar sets; the signature covers only
	// Content-Digest of them.
	add := http.Header{}
	add.Set("Content-Digest", httpsig.ContentDigest(body))
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		writeError(w, http.StatusBadGateway, "api_error", "agent-tag sidecar: no randomness for the nonce")
		return
	}
	pub := s.launchKey.Public().(ed25519.PublicKey)
	input, sig, err := httpsig.Sign(httpsig.Message{
		Method:    r.Method,
		TargetURI: out.Scheme + "://" + out.Host + out.RequestURI(),
		Header:    add,
	}, httpsig.Label, httpsig.Components, httpsig.Params{
		Created: s.cfg.Now().Unix(), Nonce: hex.EncodeToString(nonce), KeyID: tag.Fingerprint(pub),
		Alg: httpsig.Alg, Tag: httpsig.ProofTag,
	}, s.launchKey)
	if err != nil {
		s.logf("cannot sign: %v", err)
		writeError(w, http.StatusBadGateway, "api_error", "agent-tag sidecar: cannot sign the request: "+err.Error())
		return
	}
	add.Set("Signature-Input", input)
	add.Set("Signature", sig)
	add.Set("Agent-Tag-Token", s.cfg.TagToken)
	add.Set("Agent-Tag-Launch", cert)
	if s.cfg.DelegationToken != "" {
		add.Set("Agent-Tag-Delegation", s.cfg.DelegationToken)
	}
	if len(s.cfg.ReceiptTokens) > 0 {
		add.Set("Agent-Tag-Receipts", strings.Join(s.cfg.ReceiptTokens, ","))
	}

	r.TransferEncoding = nil
	r.ContentLength = int64(len(body))
	r.Body = http.NoBody
	if len(body) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL = out
			pr.Out.Host = out.Host
			stripProof(pr.Out.Header) // hop-by-hop fields are gone already
			for k, v := range add {
				pr.Out.Header[k] = v
			}
		},
		Transport:     s.transport,
		FlushInterval: -1,
		ErrorLog:      log.New(io.Discard, "", 0),
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.logf("gateway request failed: %v", err)
			writeError(w, http.StatusBadGateway, "api_error", "agent-tag sidecar: the gateway request failed: "+err.Error())
		},
	}
	rp.ServeHTTP(w, r)
}

// strip removes "/<secret>" from the request target, comparing the secret in
// constant time. rest starts with "/" and keeps the escaped path and query.
func (s *Sidecar) strip(requestURI string) (rest string, ok bool) {
	n := len(s.secret)
	if len(requestURI) < n+2 || requestURI[0] != '/' || requestURI[n+1] != '/' {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(requestURI[1:n+1]), s.secret) != 1 {
		return "", false
	}
	return requestURI[n+1:], true
}

// outgoingURL appends the request target rest (escaped path and query) to
// the gateway URL. The URL is parsed once; the signed @target-uri and the
// request line the transport writes both derive from this value.
func (s *Sidecar) outgoingURL(rest string) (*url.URL, error) {
	raw := s.gateway.Scheme + "://" + s.gateway.Host + s.gateway.EscapedPath() + rest
	u, err := url.Parse(raw)
	if err != nil || u.Host != s.gateway.Host {
		return nil, errors.New("invalid request target")
	}
	return u, nil
}

// readBody reads the request body up to the cap.
func (s *Sidecar) readBody(r *http.Request) ([]byte, int, error) {
	tooBig := fmt.Errorf("agent-tag sidecar: the request body is larger than the cap of %d bytes (--proxy-max-body)", s.cfg.MaxBody)
	if r.ContentLength > s.cfg.MaxBody {
		return nil, http.StatusRequestEntityTooLarge, tooBig
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, s.cfg.MaxBody+1))
	if err != nil {
		return nil, http.StatusBadRequest, fmt.Errorf("agent-tag sidecar: cannot read the request body: %w", err)
	}
	if int64(len(body)) > s.cfg.MaxBody {
		return nil, http.StatusRequestEntityTooLarge, tooBig
	}
	return body, 0, nil
}

// stripProof removes the fields an agent could use to smuggle a proof past
// the sidecar: signature fields, Content-Digest and every agent-tag field.
func stripProof(h http.Header) {
	for k := range h {
		l := strings.ToLower(k)
		if l == "signature" || l == "signature-input" || l == "content-digest" || l == "x-agent-tag" || strings.HasPrefix(l, "agent-tag-") {
			delete(h, k)
		}
	}
}

// writeError answers with a JSON error that Anthropic- and OpenAI-shaped
// clients both show.
func writeError(w http.ResponseWriter, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":  "error",
		"error": map[string]string{"type": typ, "message": msg},
	})
}
