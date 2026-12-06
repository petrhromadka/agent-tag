package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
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
	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/halt"
	"github.com/petrhromadka/agent-tag/internal/jose"
	"github.com/petrhromadka/agent-tag/internal/ssf"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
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
			"or a LiteLLM custom auth hook. One JSON line per request goes to --log.\n\n"+
			"Operations: /healthz, /readyz and /metrics (Prometheus text) are served on the listener or on\n"+
			"--ops-listen; SIGHUP (or --reload-file, or POST /reload on a loopback --ops-listen) reloads the\n"+
			"trust, the --policy file and the log file; SIGINT and SIGTERM drain and stop. See docs/gateway.md.\n\nFlags:\n")
		a.endUsage(fs)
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
	approvalsDir := fs.String("approvals", "", "directory of the approvals for the policy's require_approval rules: refused requests are written there and approvals read from it (default $AGENT_TAG_APPROVALS or approvals/ next to the action log)")
	reload := fs.Duration("reload", time.Minute, "rebuild the trust (keys, registries, revocation lists) this often; 0 loads it once")
	authz := fs.Bool("authz", false, "serve the authorization endpoint instead of proxying: 200 allow, 401/403/503 deny")
	authzPrefix := fs.String("authz-prefix", "", "path prefix the front proxy adds to the original path (Envoy path_prefix); removed before verifying (needs --authz)")
	trustForwarded := fs.Bool("trust-forwarded", false, "take the scheme of the signed URL from X-Forwarded-Proto when --public-url is not set (needs --authz)")
	policyFile := fs.String("policy", "", "JSON policy file: which owners, agents and purposes may use which routes, and their quotas, in require mode (reloaded on SIGHUP)")
	upstreamIdentity := fs.String("upstream-identity", "off", "tell the upstream who the verified agent is: header (Agent-Tag-Verified-Owner, -Tag and Agent-Tag-Launch fields), body (the end-user field of the request body: user and safety_identifier, metadata.user_id), header,body or off")
	opsListen := fs.String("ops-listen", "", "serve /healthz, /readyz, /metrics (and POST /reload on a loopback address) on this address instead of the gateway listener")
	reloadFile := fs.String("reload-file", "", "reload (and delete this file) whenever it appears; for platforms without SIGHUP, such as Windows")
	logMax := fs.String("log-max-size", "0", "rotate --log when it would pass this size, in bytes or with a KiB/MiB/GiB suffix; 0 never rotates")
	logKeep := fs.Int("log-keep", gateway.DefaultLogKeep, "rotated log files to keep (FILE.1 is the newest)")
	cpEvery := fs.Int("checkpoint-every", chain.DefaultEvery, "write a signed checkpoint of the log (a device or owner key signs it; docs/audit.md) every this many records; -1 turns the chain's checkpoints off")
	cpInterval := fs.Duration("checkpoint-interval", chain.DefaultInterval, "also write a checkpoint when this long has passed since the last one and a record is written")
	drain := fs.Duration("drain-delay", 0, "on SIGINT or SIGTERM, report not ready for this long before the listener stops, so a load balancer can move away")
	grace := fs.Duration("shutdown-timeout", 10*time.Second, "how long requests in flight may take to finish on SIGINT or SIGTERM")
	check := fs.Bool("check", false, "load the trust and the policy, report, and exit without listening")
	requireIDToken := fs.Bool("require-identity-token", false, "also require an identity token that another system issued for the agent (a JWT-SVID, an Entra agent token) in 'Authorization: Bearer' or "+gateway.HeaderIdentityToken+": it must verify offline against --identity-keys and name the identity of the tag's spiffe_id or entra_agent_id link, or the request is claim-invalid")
	identityKeys := fs.String("identity-keys", "", "the JWKS or SPIFFE bundle file that verifies the identity tokens (a file, never fetched; re-read when it changes; needs --require-identity-token)")
	identityAud := fs.String("identity-aud", "", "require this audience in the identity token (needs --require-identity-token)")
	identityIss := fs.String("identity-iss", "", "require this issuer in the identity token (needs --require-identity-token)")
	identityProfile := fs.String("identity-profile", "jwt-svid", "what kind of identity token to expect: "+strings.Join(jose.ProfileNames(), ", ")+" (needs --require-identity-token)")
	if code, ok := a.parseFlags(fs, args); !ok {
		return code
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
	identity, err := gateway.ParseUpstreamIdentity(*upstreamIdentity)
	if err != nil {
		a.errorf("gateway: %v", err)
		return exitUsage
	}
	if *authz && identity.Body {
		a.errorf("gateway: --upstream-identity body does not apply with --authz (the front proxy forwards the body); use header")
		return exitUsage
	}
	var identityOpts *gateway.IdentityTokenOptions
	if *requireIDToken {
		if *identityKeys == "" {
			a.errorf("gateway: --require-identity-token needs --identity-keys, the JWKS or SPIFFE bundle file that verifies the tokens")
			return exitUsage
		}
		if _, ok := jose.ProfileByName(*identityProfile); !ok && *identityProfile != jose.ProfileAuto {
			a.errorf("gateway: --identity-profile %q: want one of %s", *identityProfile, strings.Join(jose.ProfileNames(), ", "))
			return exitUsage
		}
		keys := &keyFileCache{path: *identityKeys}
		if _, err := keys.load(); err != nil {
			a.errorf("gateway: --identity-keys: %v", err)
			return exitInvalid
		}
		identityOpts = &gateway.IdentityTokenOptions{Keys: keys.load, Profile: *identityProfile, Audience: *identityAud, Issuer: *identityIss, Leeway: identityLeeway}
	} else if *identityKeys != "" || *identityAud != "" || *identityIss != "" || *identityProfile != "jwt-svid" {
		a.errorf("gateway: --identity-keys, --identity-aud, --identity-iss and --identity-profile need --require-identity-token")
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
	var rotateAt int64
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
	if *logMax != "0" {
		if rotateAt, err = parseProxyMaxBody(*logMax); err != nil {
			a.errorf("gateway: --log-max-size: %v", err)
			return exitUsage
		}
		if *logFile == "" || *logFile == "-" {
			a.errorf("gateway: --log-max-size needs --log FILE (standard output cannot be rotated)")
			return exitUsage
		}
	}
	if *logKeep < 1 || *drain < 0 || *grace <= 0 {
		a.errorf("gateway: --log-keep must be at least 1, --drain-delay not negative and --shutdown-timeout positive")
		return exitUsage
	}
	if *opsListen != "" && *opsListen == *listen && !strings.HasSuffix(*listen, ":0") {
		a.errorf("gateway: --ops-listen must differ from --listen (leave it out to serve the endpoints on the gateway listener)")
		return exitUsage
	}
	s, ok := a.open(*home)
	if !ok {
		return exitInvalid
	}

	label := *mode
	if *authz {
		label = "authz-" + *mode
	}
	metrics := gateway.NewMetrics(a.Version, label)
	trust := new(gateway.SwapTrust)
	g := &gatewayTrust{a: a, s: s, pub: pub, revs: revs, me: mine}
	if err := g.reload(trust); err != nil {
		a.errorf("gateway: %v", err)
		return exitInvalid
	}
	metrics.TrustLoaded(true, time.Now())
	policies := new(gateway.PolicyStore)
	if *policyFile != "" {
		p, err := gateway.LoadPolicy(*policyFile)
		if err != nil {
			a.errorf("gateway: --policy: %v", err)
			return exitInvalid
		}
		policies.Store(p)
		d, al := p.Rules()
		metrics.PolicyLoaded(d+al, time.Now())
		metrics.QuotaRulesLoaded(p.Quotas())
	}
	verifier := gateway.NewVerifier(trust.Load, gateway.VerifierOptions{
		MaxAge:    *maxAge,
		Nonces:    gateway.NewNonceCache(*maxAge+gateway.ClockSkew, *maxNonces),
		PublicURL: *publicURL, IdentityToken: identityOpts,
	})
	if err := verifier.ValidatePublicURL(); err != nil {
		a.errorf("gateway: --public-url: %v", err)
		return exitUsage
	}
	if *check {
		t, _ := trust.Load()
		fmt.Fprintf(a.Stdout, "gateway configuration ok (%s): %d trusted owner keys", label, len(t.Keys))
		if p := policies.Load(); p != nil {
			d, al := p.Rules()
			fmt.Fprintf(a.Stdout, ", policy with %d deny and %d allow rules%s%s", d, al, quotaNote(p.Quotas(), " and "), approvalNote(p.ApprovalRules(), " and "))
		}
		fmt.Fprintln(a.Stdout)
		return exitOK
	}

	chainPath := *logFile
	if chainPath == "-" {
		chainPath = ""
	}
	host, _ := os.Hostname()
	stream, err := chain.NewStream(chainPath, chain.Options{Name: gateway.ChainName, Host: host, Signer: chain.StoreSigner(s.Root), Every: *cpEvery, Interval: *cpInterval})
	if err != nil {
		a.errorf("gateway: --log: continuing the chain of %s: %v", chainPath, err)
		return exitInvalid
	}
	out, reopenLog, closeLog, err := a.openGatewayLog(*logFile, rotateAt, *logKeep, func() {
		metrics.LogRotated()
		stream.NoteRotation()
	})
	if err != nil {
		a.errorf("gateway: --log: %v", err)
		return exitInvalid
	}
	defer closeLog()
	lw := gateway.NewLogWriter(out)
	lw.Chain = stream
	lw.OnError = func(err error) {
		metrics.LogWriteError()
		a.errorf("gateway: writing the log: %v", err)
	}
	logger := gateway.MultiLogger(lw, metrics)

	approvals, err := a.gatewayApprovals(s, *approvalsDir)
	if err != nil {
		a.errorf("gateway: --approvals: %v", err)
		return exitInvalid
	}
	var handler http.Handler
	if *authz {
		handler, err = gateway.NewAuthz(gateway.AuthzConfig{Verifier: verifier, Mode: *mode, Prefix: *authzPrefix,
			TrustForwarded: *trustForwarded, MaxBody: bodyLimit, Policy: policies, UpstreamIdentity: identity, Approvals: approvals, Halt: gatewayHalt(s), Signals: gatewaySignals(s), Log: logger, SessionHeaders: sessions})
	} else {
		handler, err = gateway.NewProxy(gateway.ProxyConfig{Verifier: verifier, Routes: parsed, Mode: *mode,
			MaxBody: bodyLimit, Policy: policies, UpstreamIdentity: identity, Approvals: approvals, Halt: gatewayHalt(s), Signals: gatewaySignals(s), Log: logger, SessionHeaders: sessions})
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
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", *listen)
	if err != nil {
		a.errorf("gateway: %v", err)
		return exitInvalid
	}
	scheme := "http"
	if *tlsCert != "" {
		scheme = "https"
	}
	if scheme == "http" && !isLoopbackAddr(ln.Addr()) {
		a.errorf("warning: gateway listens on %s without TLS: proofs and API keys cross the network in clear (use --tls-cert and --tls-key, or a TLS terminator in front)", ln.Addr())
	}

	reloader := &gatewayReloader{a: a, src: g, trust: trust, policyPath: *policyFile, policy: policies, reopen: reopenLog, m: metrics}
	ops, opsNote, err := a.gatewayOps(gatewayOpsConfig{
		listen: *opsListen, authz: *authz, mainLoopback: isLoopbackAddr(ln.Addr()), metrics: metrics,
		trust: trust, reload: func() error { return reloader.Reload("http") },
	})
	if err != nil {
		a.errorf("gateway: %v", err)
		return exitInvalid
	}
	srv.Handler = ops.mainHandler(handler)
	var opsSrv *http.Server
	if ops.listener != nil {
		opsSrv = &http.Server{Handler: ops.side.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *reload > 0 {
		go reloader.every(ctx, *reload)
	}
	go reloader.onSignal(ctx)
	if *reloadFile != "" {
		go reloader.watchFile(ctx, *reloadFile)
	}
	fmt.Fprintf(a.Stderr, "agent-tag gateway: listening on %s://%s (%s)\n", scheme, ln.Addr(), label)
	if identity.On() {
		fmt.Fprintf(a.Stderr, "agent-tag gateway: passing the verified identity upstream (%s)\n", identity)
	}
	if p := policies.Load(); p != nil {
		d, al := p.Rules()
		fmt.Fprintf(a.Stderr, "agent-tag gateway: policy %s (%d deny, %d allow rules%s%s)\n", *policyFile, d, al, quotaNote(p.Quotas(), ", "), approvalNote(p.ApprovalRules(), ", "))
	}
	if opsNote != "" {
		fmt.Fprintf(a.Stderr, "agent-tag gateway: %s\n", opsNote)
	}

	served := make(chan error, 2)
	go func() {
		if *tlsCert != "" {
			served <- srv.ServeTLS(ln, "", "") // certificates are in srv.TLSConfig
			return
		}
		served <- srv.Serve(ln)
	}()
	if opsSrv != nil {
		go func() { served <- opsSrv.Serve(ops.listener) }()
	}
	select {
	case err := <-served:
		a.errorf("gateway: %v", err)
		return exitInvalid
	case <-ctx.Done():
	}
	stop() // a second signal ends the process at once
	ops.setDraining()
	fmt.Fprintf(a.Stderr, "agent-tag gateway: shutting down, %d requests in flight\n", metrics.InFlightNow())
	if *drain > 0 {
		time.Sleep(*drain)
	}
	shut, cancel := context.WithTimeout(context.Background(), *grace)
	defer cancel()
	if opsSrv != nil {
		_ = opsSrv.Shutdown(shut)
	}
	if err := srv.Shutdown(shut); err != nil {
		a.errorf("gateway: %d requests did not finish within %s and were cut off", metrics.InFlightNow(), *grace)
		_ = srv.Close() // long streams still open after the grace period
	}
	return exitOK
}

// approvalNote returns sep and the number of require_approval rules, or
// nothing when the policy has none.
func approvalNote(n int, sep string) string {
	if n == 0 {
		return ""
	}
	return sep + plural(n, "require_approval rule")
}

// gatewayHalt returns the gateway's halt check: whether an emergency halt order
// in the machine policy directory or in the store of the gateway's account
// covers the agents of an owner key. The orders are read at most once a
// second, so that a halt, and its clearing, reach a running gateway within
// moments and a request costs nothing while none is in force.
func gatewayHalt(s *store.Store) gateway.HaltFunc {
	var mu sync.Mutex
	var state halt.State
	var read time.Time
	return func(kid string) *gateway.HaltOrder {
		mu.Lock()
		if time.Since(read) >= time.Second {
			state, read = haltState(s), time.Now()
		}
		st := state
		mu.Unlock()
		e := st.ForKey(kid)
		if e == nil {
			return nil
		}
		return &gateway.HaltOrder{ID: e.ID(), Reason: e.Reason()}
	}
}

// gatewaySignals returns the gateway's check of the Shared Signals events this
// machine received (docs/shared-signals.md): whether one revokes the tag or the
// session of a request's agent. The received events are read, and verified
// again, at most once a second.
func gatewaySignals(s *store.Store) gateway.SignalFunc {
	r := &ssf.Reader{Home: ssfHome(s), TTL: time.Second, Config: func() (*ssf.Config, error) { return ssfConfig(s) }}
	return func(q gateway.SignalQuery) *gateway.SignalOrder {
		st := r.State()
		if len(st.Entries) == 0 {
			return nil
		}
		e := st.For(ssf.Target{TagID: q.TagID, LaunchID: q.LaunchID, Links: q.Links}, q.Launched)
		if e == nil {
			return nil
		}
		return &gateway.SignalOrder{Event: e.Event, Issuer: e.Issuer, JTI: e.JTI, Reason: oneLine(e.Reason)}
	}
}

// gatewayApprovals returns where the gateway keeps approvals: the approvals
// directory, and the approver keys read from the store, the machine policy and
// the pulled trust bundles, at most once every 30 seconds.
func (a *App) gatewayApprovals(s *store.Store, dirFlag string) (*gateway.Approvals, error) {
	dir, err := approvalDir(dirFlag)
	if err != nil {
		return nil, err
	}
	return &gateway.Approvals{Dir: dir, Approvers: cachedApprovers(s)}, nil
}

// quotaNote returns sep and the number of quota rules, or nothing when the
// policy has none (so a policy without quotas reads as it always did).
func quotaNote(n int, sep string) string {
	if n == 0 {
		return ""
	}
	return sep + plural(n, "quota")
}

// openGatewayLog opens the log destination: a file appended to with mode
// 0600 and rotated at maxSize (0: never) keeping keep rotated files, or
// standard output for "-". reopen, nil for standard output, makes the next
// record go to a fresh file at path (after an external rotation).
func (a *App) openGatewayLog(path string, maxSize int64, keep int, onRotate func()) (w io.Writer, reopen func() error, closeFn func(), err error) {
	if path == "" || path == "-" {
		return &syncedWriter{w: a.Stdout}, nil, func() {}, nil
	}
	f, err := gateway.OpenRotatingFile(gateway.RotateConfig{
		Path: path, MaxSize: maxSize, Keep: keep,
		OnRotate: onRotate,
		OnError:  func(err error) { a.errorf("gateway: %v (the record is written to the current file)", err) },
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return f, f.Reopen, func() { _ = f.Close() }, nil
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
	t := &gateway.Trust{Keys: keys, Revoked: v.revs.IsRevoked, Status: v.status}
	if v.policy != nil && v.policy.RequireRevocations != nil {
		maxAge := v.policy.RequireRevocations.MaxAge
		t.Fresh = func(kid string, now time.Time) error { return v.freshList(kid, now, maxAge) }
		t.FreshStatus = func(kid string, ref statuslist.Ref, now time.Time) error {
			return v.freshStatus(kid, ref, now, maxAge)
		}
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
