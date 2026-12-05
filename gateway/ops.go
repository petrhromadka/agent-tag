package gateway

import (
	"errors"
	"net"
	"net/http"
	"sync/atomic"
)

// Paths of the operations endpoints.
const (
	PathHealthz = "/healthz"
	PathReadyz  = "/readyz"
	PathMetrics = "/metrics"
	PathReload  = "/reload"
)

// OpsConfig configures an Ops handler. Everything is optional.
type OpsConfig struct {
	// Metrics is served at /metrics; without it that path is not served. It
	// also gets the in-flight gauge from Wrap.
	Metrics *Metrics
	// HideMetrics keeps /metrics unserved although Metrics is set, for an
	// Ops that shares a client-facing port: metrics name the owners.
	HideMetrics bool
	// Trust is what /readyz checks: a gateway whose last trust load failed
	// refuses proofs, so it is not ready. Nil skips the check.
	Trust *SwapTrust
	// Reload, when set, enables POST /reload: it runs a reload and returns
	// its error. The endpoint answers only to loopback clients.
	Reload func() error
}

// Ops serves the operations endpoints of a gateway:
//
//	GET /healthz  200 "ok" while the process serves requests (liveness)
//	GET /readyz   200 "ready", or 503 while draining for shutdown or when
//	              the trust could not be loaded (readiness)
//	GET /metrics  the Prometheus text format (see Metrics)
//	POST /reload  reloads the trust, the policy and the log file; answers
//	              only loopback clients, and only when OpsConfig.Reload is set
//
// Mount it on a listener of its own (Handler), or in front of the gateway's
// handler (Wrap). The bodies are plain text with no detail from the trust or
// the policy: details go to the operator's log, not to whoever can reach the
// port.
type Ops struct {
	cfg      OpsConfig
	draining atomic.Bool
}

// NewOps returns the handler.
func NewOps(cfg OpsConfig) *Ops { return &Ops{cfg: cfg} }

// SetDraining makes /readyz answer 503 from now on: a load balancer stops
// sending new requests while requests in flight finish.
func (o *Ops) SetDraining() { o.draining.Store(true) }

// Draining reports whether SetDraining was called.
func (o *Ops) Draining() bool { return o.draining.Load() }

// Ready reports whether the gateway can decide requests: not draining and,
// when a trust is configured, its last load succeeded. The error names the
// cause without detail.
func (o *Ops) Ready() error {
	if o.draining.Load() {
		return errors.New("shutting down")
	}
	if o.cfg.Trust != nil {
		if _, err := o.cfg.Trust.Load(); err != nil {
			return errors.New("trust not loaded")
		}
	}
	return nil
}

// Handler serves the endpoints; any other path is 404.
func (o *Ops) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !o.serve(w, r) {
			plain(w, http.StatusNotFound, "not found")
		}
	})
}

// Wrap serves the endpoints on the paths above and everything else with
// next, counting the requests next serves in the in-flight gauge. Use it
// only where no client path can be one of these (the proxy's routes always
// start with a route prefix; the authorization endpoint sees every path).
func (o *Ops) Wrap(next http.Handler) http.Handler {
	next = o.Instrument(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !o.serve(w, r) {
			next.ServeHTTP(w, r)
		}
	})
}

// Instrument counts the requests next serves in the in-flight gauge.
func (o *Ops) Instrument(next http.Handler) http.Handler {
	m := o.cfg.Metrics
	if m == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.InFlight(1)
		defer m.InFlight(-1)
		next.ServeHTTP(w, r)
	})
}

// serve answers an operations request and reports whether r was one. The
// path is matched exactly and the paths are not routed through a ServeMux,
// which would redirect unclean paths of the proxy's traffic.
func (o *Ops) serve(w http.ResponseWriter, r *http.Request) bool {
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case r.URL.Path == PathHealthz && get:
		plain(w, http.StatusOK, "ok")
	case r.URL.Path == PathReadyz && get:
		if err := o.Ready(); err != nil {
			plain(w, http.StatusServiceUnavailable, "not ready: "+err.Error())
			return true
		}
		plain(w, http.StatusOK, "ready")
	case r.URL.Path == PathMetrics && get && o.cfg.Metrics != nil && !o.cfg.HideMetrics:
		w.Header().Set("Content-Type", MetricsContentType)
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet {
			_, _ = o.cfg.Metrics.WriteTo(w)
		}
	case r.URL.Path == PathReload && r.Method == http.MethodPost && o.cfg.Reload != nil:
		o.reload(w, r)
	default:
		return false
	}
	return true
}

func plain(w http.ResponseWriter, status int, body string) {
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body + "\n"))
}

func (o *Ops) reload(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackRemote(r.RemoteAddr) {
		plain(w, http.StatusForbidden, "reload is allowed from the loopback address only")
		return
	}
	if err := o.cfg.Reload(); err != nil {
		plain(w, http.StatusInternalServerError, "reload failed: see the gateway's log on standard error")
		return
	}
	plain(w, http.StatusOK, "reloaded")
}

func isLoopbackRemote(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
