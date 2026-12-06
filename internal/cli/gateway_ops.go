package cli

import (
	"context"
	"errors"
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
)

// gatewayReloader reloads what a running gateway reads from disk: the trust
// (keys, registries, revocation lists), the policy file and the log file. A
// timer reloads the trust only; a signal, the reload file or POST /reload
// reload everything, so a policy changes only when the operator says so.
type gatewayReloader struct {
	a          *App
	src        *gatewayTrust
	trust      *gateway.SwapTrust
	policyPath string
	policy     *gateway.PolicyStore
	reopen     func() error // nil when the log goes to standard output
	m          *gateway.Metrics

	mu          sync.Mutex
	trustFailed bool
}

// Reload runs one reload. trigger is signal, file, http or timer; it is the
// label of the metric. A failed trust load makes the gateway refuse proofs
// (verifier-unavailable) until a later one succeeds; a failed policy load
// keeps the previous policy, so a typo in the file never opens the gateway.
func (r *gatewayReloader) Reload(trigger string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	full := trigger != "timer"
	var parts []string
	var errs []error

	terr := r.src.reload(r.trust)
	if terr != nil {
		errs = append(errs, fmt.Errorf("trust: %w", terr))
		parts = append(parts, "trust FAILED (refusing proofs until it loads)")
		r.m.TrustLoaded(false, now)
	} else {
		parts = append(parts, "trust ok")
		r.m.TrustLoaded(true, now)
	}
	failedBefore := r.trustFailed
	r.trustFailed = terr != nil
	if full && r.policyPath != "" {
		if p, err := gateway.LoadPolicy(r.policyPath); err != nil {
			errs = append(errs, fmt.Errorf("--policy: %w", err))
			parts = append(parts, "policy FAILED (the previous policy stays)")
		} else {
			r.policy.Store(p)
			d, al := p.Rules()
			r.m.PolicyLoaded(d+al, now)
			r.m.QuotaRulesLoaded(p.Quotas())
			parts = append(parts, fmt.Sprintf("policy ok (%d deny, %d allow rules%s)", d, al, quotaNote(p.Quotas(), ", ")))
		}
	}
	if full && r.reopen != nil {
		if err := r.reopen(); err != nil {
			errs = append(errs, fmt.Errorf("--log: %w", err))
			parts = append(parts, "log FAILED to reopen")
		} else {
			parts = append(parts, "log reopened")
		}
	}
	err := errors.Join(errs...)
	r.m.Reload(trigger, err == nil)

	if !full { // the timer reports a failure once and the recovery once
		switch {
		case terr != nil && !failedBefore:
			r.a.errorf("gateway: reloading the trust failed, refusing proofs until it succeeds: %v", terr)
		case terr == nil && failedBefore:
			r.a.errorf("gateway: trust reloaded")
		}
		return err
	}
	if err != nil {
		r.a.errorf("gateway: reload (%s): %s: %v", trigger, strings.Join(parts, ", "), err)
	} else {
		fmt.Fprintf(r.a.Stderr, "agent-tag gateway: reload (%s): %s\n", trigger, strings.Join(parts, ", "))
	}
	return err
}

// every reloads the trust on a timer until ctx ends.
func (r *gatewayReloader) every(ctx context.Context, d time.Duration) {
	tick := time.NewTicker(d)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_ = r.Reload("timer")
		}
	}
}

// onSignal reloads everything on SIGHUP. Windows never delivers it; there
// the reload file or POST /reload do the job.
func (r *gatewayReloader) onSignal(ctx context.Context) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP)
	defer signal.Stop(c)
	for {
		select {
		case <-ctx.Done():
			return
		case <-c:
			_ = r.Reload("signal")
		}
	}
}

// watchFile reloads everything whenever the flag file exists, and removes
// it. If the file cannot be removed it is not acted on again, so a flag file
// in a read-only place cannot cause a reload every second.
func (r *gatewayReloader) watchFile(ctx context.Context, path string) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	broken := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if _, err := os.Stat(path); err != nil {
			broken = false
			continue
		}
		if broken {
			continue
		}
		if err := os.Remove(path); err != nil {
			r.a.errorf("gateway: --reload-file %s cannot be removed, ignoring it until it is gone: %v", path, err)
			broken = true
			continue
		}
		_ = r.Reload("file")
	}
}

// gatewayOpsConfig is what gatewayOps needs.
type gatewayOpsConfig struct {
	listen       string // --ops-listen
	authz        bool
	mainLoopback bool
	metrics      *gateway.Metrics
	trust        *gateway.SwapTrust
	reload       func() error
}

// gatewayOpsSet is the operations endpoints of a running gateway: the Ops
// on the gateway's own listener and, with --ops-listen, the one on a
// listener of its own.
type gatewayOpsSet struct {
	main     *gateway.Ops
	side     *gateway.Ops
	listener net.Listener
	wrap     bool // the endpoints are served on the gateway listener
}

// gatewayOps decides where the endpoints live. With --ops-listen they are on
// that listener only. Without it they share the gateway's listener, except
// that /metrics (which names the owners) is not served there when the
// listener is not on a loopback address, and nothing is served there with
// --authz, where every path is a check request. The note says what applies.
func (a *App) gatewayOps(c gatewayOpsConfig) (*gatewayOpsSet, string, error) {
	set := &gatewayOpsSet{}
	set.main = gateway.NewOps(gateway.OpsConfig{Metrics: c.metrics, Trust: c.trust, HideMetrics: c.listen == "" && !c.mainLoopback})
	switch {
	case c.listen != "":
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", c.listen)
		if err != nil {
			return nil, "", fmt.Errorf("--ops-listen: %w", err)
		}
		set.listener = ln
		cfg := gateway.OpsConfig{Metrics: c.metrics, Trust: c.trust}
		note := "ops on http://" + ln.Addr().String() + " (/healthz /readyz /metrics"
		if isLoopbackAddr(ln.Addr()) {
			cfg.Reload = c.reload
			note += " and POST /reload"
		} else {
			a.errorf("warning: the ops listener %s is not on a loopback address: /readyz and /metrics are open to whoever can reach it (and POST /reload is off); restrict it by network", ln.Addr())
		}
		set.side = gateway.NewOps(cfg)
		return set, note + ")", nil
	case c.authz:
		return set, "no /healthz, /readyz or /metrics on this listener, where every path is a check request (use --ops-listen)", nil
	}
	set.wrap = true
	if !c.mainLoopback {
		return set, "/healthz and /readyz on this address; /metrics and /reload need --ops-listen (the listener is not on a loopback address)", nil
	}
	return set, "/healthz, /readyz and /metrics on this address; POST /reload needs --ops-listen", nil
}

// mainHandler returns the handler of the gateway's listener.
func (s *gatewayOpsSet) mainHandler(h http.Handler) http.Handler {
	if s.wrap {
		return s.main.Wrap(h)
	}
	return s.main.Instrument(h)
}

// setDraining makes every /readyz answer 503.
func (s *gatewayOpsSet) setDraining() {
	s.main.SetDraining()
	if s.side != nil {
		s.side.SetDraining()
	}
}
