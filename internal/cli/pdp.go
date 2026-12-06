package cli

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/petrhromadka/agent-tag/gateway"
	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/audit"
	"github.com/petrhromadka/agent-tag/internal/authzen"
	"github.com/petrhromadka/agent-tag/internal/store"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

const pdpUsage = `Usage: agent-tag pdp serve [flags]

Serves an AuthZEN 1.0 policy decision point: POST /access/v1/evaluation, POST
/access/v1/evaluations and GET /.well-known/authzen-configuration. A PEP (LiteLLM,
Envoy, an MCP gateway, another agent-tag hook or gateway) asks whether an agent
may do something; the answer comes from agent-tag's own policies: the signature,
expiry and revocation of the tag, the tool scope of the tag and of its delegation
receipt, the hook policy's deny rules, the gateway policy file and an emergency
halt. See docs/authzen.md.
Run 'agent-tag help pdp serve' for the flags.

Example:
  agent-tag pdp serve --listen 127.0.0.1:8181
`

// pdp is 'agent-tag pdp'.
func (a *App) pdp(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "serve":
			return a.pdpServe(args[1:])
		case "help", "-h", "-help", "--help":
			fmt.Fprint(a.Stdout, pdpUsage)
			return exitOK
		}
		a.errorf("pdp: unknown subcommand %q (want serve)", args[0])
	}
	fmt.Fprint(a.Stderr, pdpUsage)
	return exitUsage
}

func (a *App) pdpServe(args []string) int {
	fs, home := a.flags("pdp serve")
	fs.Usage = func() {
		fmt.Fprint(a.Stderr, pdpUsage+"\nFlags:\n")
		a.endUsage(fs)
	}
	listen := fs.String("listen", "127.0.0.1:8181", "address to listen on")
	publicURL := fs.String("public-url", "", "the PDP's identifier in its metadata document, such as https://pdp.example.com (default: derived from the request)")
	tokenEnv := fs.String("token-env", "", "name of the environment variable that holds the bearer token a PEP must present (required for an address that is not loopback)")
	gwPolicy := fs.String("gateway-policy", "", "a gateway policy file: its deny and allow rules and the receipt routes decide http.request evaluations (read again on SIGHUP)")
	reload := fs.Duration("reload", 10*time.Second, "read the trust (keys, registries, revocation lists) again when it is this old; a revocation reaches the PDP at the latest then; 0 reads it for every evaluation")
	logFile := fs.String("log", "", "append one JSON line per evaluation to this file (mode 0600); - is standard output")
	tlsCert := fs.String("tls-cert", "", "serve TLS with this certificate chain file (needs --tls-key)")
	tlsKey := fs.String("tls-key", "", "private key file of --tls-cert")
	if _, code, ok := a.parse(fs, args); !ok {
		return code
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		a.errorf("pdp serve: --tls-cert and --tls-key go together")
		return exitUsage
	}
	token := ""
	if *tokenEnv != "" {
		if token = strings.TrimSpace(os.Getenv(*tokenEnv)); token == "" {
			a.errorf("pdp serve: --token-env %s names an environment variable that is empty or not set", *tokenEnv)
			return exitInvalid
		}
	}
	s, err := store.Open(*home)
	if err != nil {
		a.errorf("pdp serve: %v", err)
		return exitInvalid
	}
	d := &pdpDecider{a: a, s: s, reload: *reload}
	if *gwPolicy != "" {
		if err := d.loadGatewayPolicy(*gwPolicy); err != nil {
			a.errorf("pdp serve: %v", err)
			return exitInvalid
		}
	}
	var logOut *os.File
	switch *logFile {
	case "":
	case "-":
		logOut = os.Stdout
	default:
		if logOut, err = os.OpenFile(*logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
			a.errorf("pdp serve: --log: %v", err)
			return exitInvalid
		}
		defer logOut.Close()
	}
	d.log = logOut
	handler, err := authzen.NewServer(authzen.ServerConfig{Decider: d, Issuer: *publicURL, Token: token})
	if err != nil {
		a.errorf("pdp serve: %v", err)
		return exitInvalid
	}
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute}
	if *tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			a.errorf("pdp serve: --tls-cert: %v", err)
			return exitInvalid
		}
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", *listen)
	if err != nil {
		a.errorf("pdp serve: %v", err)
		return exitInvalid
	}
	if !isLoopbackAddr(ln.Addr()) {
		if token == "" {
			_ = ln.Close()
			a.errorf("pdp serve: %s is not a loopback address: set --token-env, so that only a PEP that has the token can ask about your agents", *listen)
			return exitInvalid
		}
		if *tlsCert == "" {
			a.errorf("warning: the PDP listens on %s without TLS: the bearer token and the questions cross the network in clear", ln.Addr())
		}
	}
	scheme := "http"
	if *tlsCert != "" {
		scheme = "https"
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if *gwPolicy != "" {
		go d.reloadOnSignal(ctx, *gwPolicy)
	}
	fmt.Fprintf(a.Stderr, "agent-tag pdp: listening on %s://%s\n", scheme, ln.Addr())
	served := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			served <- srv.ServeTLS(ln, "", "")
			return
		}
		served <- srv.Serve(ln)
	}()
	select {
	case err := <-served:
		a.errorf("pdp serve: %v", err)
		return exitInvalid
	case <-ctx.Done():
	}
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	return exitOK
}

// pdpDecider answers evaluations from agent-tag's own policies.
type pdpDecider struct {
	a      *App
	s      *store.Store
	log    *os.File
	reload time.Duration

	mu       sync.Mutex
	v        *verifier
	loadedAt time.Time
	gw       *gateway.Policy
}

func (d *pdpDecider) loadGatewayPolicy(path string) error {
	p, err := gateway.LoadPolicy(path)
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.gw = p
	d.mu.Unlock()
	return nil
}

func (d *pdpDecider) reloadOnSignal(ctx context.Context, path string) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	defer signal.Stop(ch)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ch:
			if err := d.loadGatewayPolicy(path); err != nil {
				d.a.errorf("agent-tag pdp: the gateway policy was not reloaded: %v", err)
			} else {
				d.a.errorf("agent-tag pdp: the gateway policy was reloaded")
			}
		}
	}
}

func (d *pdpDecider) verifier() (*verifier, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.v != nil && d.reload > 0 && time.Since(d.loadedAt) < d.reload {
		return d.v, nil
	}
	v, err := d.a.loadVerifier(d.s, nil, nil)
	if err != nil {
		return nil, err
	}
	d.v, d.loadedAt = v, time.Now()
	return v, nil
}

func (d *pdpDecider) gatewayPolicy() *gateway.Policy {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.gw
}

// pdpAnswer is what a decision comes to, before it is a Decision.
type pdpAnswer struct {
	deny    bool
	reason  string
	rule    string // the deny rule, gateway policy rule or tag/receipt that decided
	matcher string // the scope matcher that failed
}

func denyBecause(rule, matcher, format string, args ...any) pdpAnswer {
	return pdpAnswer{deny: true, reason: fmt.Sprintf(format, args...), rule: rule, matcher: matcher}
}

// Decide implements authzen.Decider.
func (d *pdpDecider) Decide(_ context.Context, r authzen.Request) authzen.Decision {
	ans := d.decide(r)
	dec := authzen.Decision{Decision: !ans.deny, Context: map[string]any{"source": "agent-tag"}}
	if ans.deny {
		dec.Context["reason"], _ = audit.Clean(ans.reason, audit.MaxSummary)
		if ans.rule != "" {
			dec.Context["rule"] = ans.rule
		}
		if ans.matcher != "" {
			dec.Context["matcher"] = ans.matcher
		}
	}
	d.record(r, dec, ans)
	return dec
}

func (d *pdpDecider) record(r authzen.Request, dec authzen.Decision, ans pdpAnswer) {
	if d.log == nil {
		return
	}
	line, err := json.Marshal(map[string]any{
		"time": time.Now().UTC().Format(time.RFC3339Nano), "tag_id": r.Subject.ID, "action": r.Action.Name,
		"resource_type": r.Resource.Type, "resource_id": r.Resource.ID, "decision": dec.Decision, "reason": ans.reason, "rule": ans.rule,
	})
	if err == nil {
		_, _ = d.log.Write(append(line, '\n'))
	}
}

func (d *pdpDecider) decide(r authzen.Request) pdpAnswer {
	if r.Subject.Type != authzen.SubjectAgent {
		return denyBecause("", "", "the subject type %q is not %q: this PDP decides about agents", r.Subject.Type, authzen.SubjectAgent)
	}
	switch r.Action.Name {
	case authzen.ActionToolCall, authzen.ActionHTTPRequest, authzen.ActionLaunch:
	default:
		return denyBecause("", "", "the action %q is not one this PDP decides (%s, %s, %s)", r.Action.Name, authzen.ActionToolCall, authzen.ActionHTTPRequest, authzen.ActionLaunch)
	}
	id := r.Subject.ID
	if !tag.IsID(id) {
		return denyBecause("", "", "the subject %q is not a tag id", id)
	}
	v, err := d.verifier()
	if err != nil {
		return denyBecause("", "", "the trust of this PDP could not be loaded: %v", err)
	}
	token, _ := r.Subject.Properties["token"].(string)
	if token == "" || !tag.IsToken(token) {
		if token, err = d.s.Resolve(id, nil); err != nil {
			return denyBecause("", "", "this PDP has no tag %s (it reads the store, or the token in subject.properties.token)", id)
		}
	}
	t, err := v.verifyAnyHost(token, time.Now())
	if t != nil && t.ID != id {
		return denyBecause("", "", "the token is the tag %s, not %s", t.ID, id)
	}
	if err != nil {
		return denyBecause("", "", "the tag %s does not verify: %s", id, strings.SplitN(err.Error(), "\n", 2)[0])
	}
	if e := haltState(d.s).For(t.ID); e != nil {
		return denyBecause(e.ID(), "", "halted (%s): %s", e.ID(), haltWhy(e))
	}
	scopes, rcpt := d.scopesOf(t, v, r)
	switch r.Action.Name {
	case authzen.ActionToolCall:
		return d.decideTool(t, scopes, r)
	case authzen.ActionHTTPRequest:
		return d.decideRoute(t, scopes, rcpt, r)
	}
	return pdpAnswer{}
}

// scopesOf returns the tool scopes that restrict the agent: the tag's and,
// when the subject names a delegation receipt of this tag that verifies, the
// receipt's.
func (d *pdpDecider) scopesOf(t *tag.Tag, v *verifier, r authzen.Request) ([]scopeSource, *tag.Receipt) {
	var out []scopeSource
	if !t.ToolScope.Empty() {
		out = append(out, scopeSource{By: "tag", Scope: t.ToolScope})
	}
	id, _ := r.Subject.Properties["receipt"].(string)
	if !tag.IsReceiptID(id) {
		return out, nil
	}
	tok, err := d.s.ResolveReceipt(id, nil)
	if err != nil {
		return out, nil
	}
	rc, err := tag.ParseReceipt(tok)
	if err != nil || rc.Root != t.ID || rc.KID != t.KID {
		return out, nil
	}
	if pub, ok := v.trust.Lookup(rc.KID); !ok || !rc.VerifySignature(pub) {
		return out, nil
	}
	if !rc.ToolScope.Empty() {
		out = append(out, scopeSource{By: "receipt " + rc.ID, Scope: rc.ToolScope})
	}
	return out, rc
}

// stringProp reads a string property of an entity.
func stringProp(e *authzen.Entity, k string) string {
	s, _ := e.Properties[k].(string)
	return s
}

func (d *pdpDecider) decideTool(t *tag.Tag, scopes []scopeSource, r authzen.Request) pdpAnswer {
	call := audit.Call{Tool: r.Resource.ID, Class: stringProp(r.Resource, "class"), MCPServer: stringProp(r.Resource, "mcp_server"), MCPTool: stringProp(r.Resource, "mcp_tool")}
	if call.Class == "" {
		call.Class = audit.ClassOther
	}
	if r.Resource.Type == authzen.ResourceMCPTool {
		if tool := stringProp(r.Resource, "tool"); tool != "" {
			call.Tool = tool
		}
		if call.MCPServer == "" || call.MCPTool == "" {
			server, tool, _ := strings.Cut(r.Resource.ID, "/")
			call.MCPServer, call.MCPTool = server, tool
		}
		call.Class = audit.ClassMCP
	}
	call.Args = toolArguments(r.Resource, call.Class)
	pol, err := hookPolicy()
	if err != nil {
		d.a.errorf("agent-tag pdp: the hook policy was not applied as a whole: %v", err)
	}
	facts := pol.Facts(call, "")
	if rule := pol.MatchDeny(facts); rule != nil {
		why := "the hook policy's deny rule " + rule.ID + " matches"
		if rule.Message != "" {
			why += ": " + rule.Message
		}
		return denyBecause(rule.ID, rule.Matchers(), "%s", why)
	}
	for _, src := range scopes {
		if v, _ := approval.CheckScope(src.Scope, facts); v != nil {
			return denyBecause(src.By, v.Key(), "it is outside the tool scope of its %s (%s: %s)", src.By, v.Key(), v.Detail())
		}
	}
	return pdpAnswer{}
}

// toolArguments reads the arguments a PEP sent in the resource (properties.
// arguments, an object), or builds the one the summary stands for: a shell
// call's first command word, a file tool's path, a web tool's host. The hook
// sends the summary, never the arguments.
func toolArguments(res *authzen.Entity, class string) json.RawMessage {
	if args, ok := res.Properties["arguments"].(map[string]any); ok {
		if b, err := json.Marshal(args); err == nil {
			return b
		}
	}
	summary := stringProp(res, "summary")
	if summary == "" {
		return nil
	}
	var key, val string
	switch class {
	case audit.ClassShell:
		key, val = "command", summary
	case audit.ClassFile:
		key, val = "file_path", summary
	case audit.ClassWeb:
		key, val = "url", "https://"+summary
	default:
		return nil
	}
	b, _ := json.Marshal(map[string]string{key: val})
	return b
}

func (d *pdpDecider) decideRoute(t *tag.Tag, scopes []scopeSource, rcpt *tag.Receipt, r authzen.Request) pdpAnswer {
	path := r.Resource.ID
	if !strings.HasPrefix(path, "/") {
		return denyBecause("", "", "the route %q is not a path", path)
	}
	host, server := stringProp(r.Resource, "host"), stringProp(r.Resource, "mcp_server")
	if server == "" {
		server = mcpServerOfPath(path)
	}
	for _, src := range scopes {
		if v := approval.CheckRoute(src.Scope, host, server); v != nil {
			return denyBecause(src.By, v.Key(), "the tool scope of the %s does not allow this route (%s: %s)", src.By, v.Key(), v.Detail())
		}
	}
	if rcpt != nil && len(rcpt.Routes) > 0 && !tag.RoutesAllow(rcpt.Routes, path) {
		return denyBecause(rcpt.ID, "", "the delegation receipt of sub-agent %q allows only the routes %s, not %s", rcpt.Agent, strings.Join(rcpt.Routes, ", "), path)
	}
	if pol := d.gatewayPolicy(); pol != nil {
		res := gateway.Result{Verdict: gateway.VerdictVerified, TagID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind, Purpose: t.Purpose}
		if dec := pol.Eval(res, path); dec.Denied() {
			why := dec.Reason
			if dec.Message != "" {
				why += ". " + dec.Message
			}
			return denyBecause(dec.Rule, "", "the gateway policy does not allow this request: %s", why)
		}
	}
	return pdpAnswer{}
}

// mcpServerOfPath returns the server a path "/mcp/<server>/..." names.
func mcpServerOfPath(path string) string {
	rest, ok := strings.CutPrefix(path, "/mcp/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}
