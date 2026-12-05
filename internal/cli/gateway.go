package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// gateway runs the verifying reverse proxy, or with --authz the verifying
// authorization endpoint for Envoy and LiteLLM (spec section 14.6).
func (a *App) gateway(args []string) int {
	fs, home := a.flags("gateway")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, "Usage: agent-tag gateway [flags]\n\n"+
			"Verifies the launch proof of each model API request (the signature that 'agent-tag run --proxy'\n"+
			"adds) and forwards the request to its upstream with the proof removed. In observe mode every\n"+
			"request is forwarded and the verdict is logged; in require mode untagged and invalid requests\n"+
			"are refused. With --authz it only answers allow or deny, for an Envoy ext_authz http_service\n"+
			"or a LiteLLM custom auth hook. One JSON line per request goes to --log.\n\nFlags:\n")
		fs.PrintDefaults()
	}
	listen := fs.String("listen", "127.0.0.1:8443", "address to listen on")
	mode := fs.String("mode", gateway.ModeObserve, "observe: forward everything and log the verdict; require: refuse untagged and invalid requests")
	var routes, sessions, me, pub, revs multi
	fs.Var(&routes, "route", "route requests below a path prefix to an upstream, as /prefix/=https://host (repeatable; default: /anthropic/, /openai/ and /gemini/ to the vendors)")
	logFile := fs.String("log", "-", "append the JSONL log to this file (mode 0600); - is standard output")
	tlsCert := fs.String("tls-cert", "", "serve TLS with this certificate chain file (needs --tls-key)")
	tlsKey := fs.String("tls-key", "", "private key file of --tls-cert")
	publicURL := fs.String("public-url", "", "scheme and host clients sign requests for, such as https://gw.example.com (set it behind a TLS terminator)")
	maxAge := fs.Duration("max-age", gateway.DefaultMaxAge, "oldest signature accepted")
	maxBody := fs.String("max-body", "64MiB", "largest request body, in bytes or with a KiB/MiB/GiB suffix; larger requests get 413")
	maxNonces := fs.Int("max-nonces", gateway.DefaultMaxNonces, "capacity of the replay cache; when it is full requests fail with 503")
	fs.Var(&sessions, "session-header", "request field to log as session_id (repeatable; default x-claude-code-session-id, session-id, session_id)")
	fs.Var(&me, "me", "count tags of this key as mine: a fingerprint or short key id (repeatable; default: the owner keys in the store)")
	fs.Var(&pub, "pub", "trust only this public key file instead of the store's trusted keys (repeatable)")
	fs.Var(&revs, "revocations", "also read this revocation list file (repeatable)")
	reload := fs.Duration("reload", time.Minute, "rebuild the trust (keys, registries, revocation lists) this often; 0 loads it once")
	authz := fs.Bool("authz", false, "serve the authorization endpoint instead of proxying: 200 allow, 401/403/503 deny")
	authzPrefix := fs.String("authz-prefix", "", "path prefix the front proxy adds to the original path (Envoy path_prefix); removed before verifying (needs --authz)")
	trustForwarded := fs.Bool("trust-forwarded", false, "take the scheme of the signed URL from X-Forwarded-Proto when --public-url is not set (needs --authz)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		a.errorf("gateway: unexpected argument %q", fs.Arg(0))
		return exitUsage
	}
	if *mode != gateway.ModeObserve && *mode != gateway.ModeRequire {
		a.errorf("gateway: --mode must be observe or require")
		return exitUsage
	}
	if (*authzPrefix != "" || *trustForwarded) && !*authz {
		a.errorf("gateway: --authz-prefix and --trust-forwarded need --authz")
		return exitUsage
	}
	if *authz && len(routes) > 0 {
		a.errorf("gateway: --route does not apply with --authz (the front proxy forwards the traffic)")
		return exitUsage
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		a.errorf("gateway: --tls-cert and --tls-key go together")
		return exitUsage
	}
	if *maxAge <= 0 || *maxNonces <= 0 || *reload < 0 {
		a.errorf("gateway: --max-age and --max-nonces must be positive and --reload not negative")
		return exitUsage
	}
	bodyLimit, err := parseProxyMaxBody(*maxBody)
	if err != nil {
		a.errorf("gateway: --max-body: %v", err)
		return exitUsage
	}
	var parsed []gateway.Route
	for _, spec := range routes {
		r, err := gateway.ParseRoute(spec)
		if err != nil {
			a.errorf("gateway: --route: %v", err)
			return exitUsage
		}
		parsed = append(parsed, r)
	}
	mine, err := parseMe(me)
	if err != nil {
		a.errorf("gateway: %v", err)
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}

	trust := new(gateway.SwapTrust)
	g := &gatewayTrust{a: a, s: s, pub: pub, revs: revs, me: mine}
	if err := g.reload(trust); err != nil {
		a.errorf("gateway: %v", err)
		return exitInvalid
	}
	verifier := gateway.NewVerifier(trust.Load, gateway.VerifierOptions{
		MaxAge:    *maxAge,
		Nonces:    gateway.NewNonceCache(*maxAge+gateway.ClockSkew, *maxNonces),
		PublicURL: *publicURL,
	})
	if err := verifier.ValidatePublicURL(); err != nil {
		a.errorf("gateway: --public-url: %v", err)
		return exitUsage
	}

	out, closeLog, err := a.openGatewayLog(*logFile)
	if err != nil {
		a.errorf("gateway: --log: %v", err)
		return exitInvalid
	}
	defer closeLog()
	lw := gateway.NewLogWriter(out)
	lw.OnError = func(err error) { a.errorf("gateway: writing the log: %v", err) }

	var handler http.Handler
	if *authz {
		handler, err = gateway.NewAuthz(gateway.AuthzConfig{Verifier: verifier, Mode: *mode, Prefix: *authzPrefix,
			TrustForwarded: *trustForwarded, MaxBody: bodyLimit, Log: lw, SessionHeaders: sessions})
	} else {
		handler, err = gateway.NewProxy(gateway.ProxyConfig{Verifier: verifier, Routes: parsed, Mode: *mode,
			MaxBody: bodyLimit, Log: lw, SessionHeaders: sessions})
	}
	if err != nil {
		a.errorf("gateway: %v", err)
		return exitUsage
	}

	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	if *tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			a.errorf("gateway: --tls-cert: %v", err)
			return exitInvalid
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		a.errorf("gateway: %v", err)
		return exitInvalid
	}
	scheme, label := "http", *mode
	if *tlsCert != "" {
		scheme = "https"
	}
	if *authz {
		label = "authz-" + *mode
	}
	if scheme == "http" && !isLoopbackAddr(ln.Addr()) {
		a.errorf("warning: gateway listens on %s without TLS: proofs and API keys cross the network in clear (use --tls-cert and --tls-key, or a TLS terminator in front)", ln.Addr())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *reload > 0 {
		go g.reloadEvery(ctx, trust, *reload)
	}
	fmt.Fprintf(a.Stderr, "agent-tag gateway: listening on %s://%s (%s)\n", scheme, ln.Addr(), label)

	served := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			served <- srv.ServeTLS(ln, "", "") // certificates are in srv.TLSConfig
			return
		}
		served <- srv.Serve(ln)
	}()
	select {
	case err := <-served:
		a.errorf("gateway: %v", err)
		return exitInvalid
	case <-ctx.Done():
	}
	stop()
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shut); err != nil {
		_ = srv.Close() // long streams still open after the grace period
	}
	return exitOK
}

// openGatewayLog opens the log destination: a file appended to with mode
// 0600, or standard output for "-".
func (a *App) openGatewayLog(path string) (io.Writer, func(), error) {
	if path == "" || path == "-" {
		return &syncedWriter{w: a.Stdout}, func() {}, nil
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, nil, err
	}
	return f, func() { _ = f.Close() }, nil
}

// syncedWriter serializes writes to a writer shared with other output.
type syncedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncedWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// isLoopbackAddr reports whether a listener address is a loopback one.
func isLoopbackAddr(addr net.Addr) bool {
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// parseMe checks --me values: a fingerprint (32 hex) or short key id (12).
func parseMe(me []string) ([]string, error) {
	var out []string
	for _, k := range me {
		k = strings.ToLower(k)
		if !isHex(k, 12) && !isHex(k, 32) {
			return nil, fmt.Errorf("--me %s: want a key fingerprint (32 hex) or short key id (12 hex)", k)
		}
		out = append(out, k)
	}
	return out, nil
}

// gatewayTrust builds the gateway's trust from the machine policy or store
// the way verify does, and again on every reload.
type gatewayTrust struct {
	a    *App
	s    *store.Store
	pub  []string
	revs []string
	me   []string
}

// load builds one snapshot of trust.
func (g *gatewayTrust) load() (*gateway.Trust, error) {
	v, err := g.a.loadVerifier(g.s, g.pub, g.revs)
	if err != nil {
		return nil, err
	}
	keys := make([]ed25519.PublicKey, 0, len(v.trust))
	for _, k := range v.trust {
		keys = append(keys, k)
	}
	t := &gateway.Trust{Keys: keys, Revoked: v.revs.IsRevoked}
	if v.policy != nil && v.policy.RequireRevocations != nil {
		maxAge := v.policy.RequireRevocations.MaxAge
		t.Fresh = func(kid string, now time.Time) error { return v.freshList(kid, now, maxAge) }
	}
	own := g.me
	if len(own) == 0 {
		set, err := g.s.OwnKeys()
		if err != nil {
			return nil, err
		}
		for _, k := range set {
			own = append(own, tag.Fingerprint(k))
		}
	}
	if len(own) > 0 { // without own keys every trusted key counts as mine
		t.Mine = func(kid string) bool {
			for _, o := range own {
				if o == kid || (len(o) == 12 && o == tag.ShortKeyID(kid)) {
					return true
				}
			}
			return false
		}
	}
	return t, nil
}

// reload swaps in a fresh trust. On failure the gateway refuses proofs as
// verifier-unavailable until a later reload succeeds.
func (g *gatewayTrust) reload(dst *gateway.SwapTrust) error {
	t, err := g.load()
	if err != nil {
		dst.Fail(err)
		return err
	}
	dst.Store(t)
	return nil
}

// reloadEvery reloads the trust until ctx ends, reporting a failure once and
// the recovery once.
func (g *gatewayTrust) reloadEvery(ctx context.Context, dst *gateway.SwapTrust, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	failed := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		err := g.reload(dst)
		switch {
		case err != nil && !failed:
			g.a.errorf("gateway: reloading the trust failed, refusing proofs until it succeeds: %v", err)
			failed = true
		case err == nil && failed:
			g.a.errorf("gateway: trust reloaded")
			failed = false
		}
	}
}
