// Package dashboard serves the agent-tag web dashboard: a read-only view of
// the agents running on this machine, the tags and revocations it knows, the
// launch log, and, from files named on the command line, a reconcile report
// and a gateway log.
//
// The dashboard is a local tool. It listens on the loopback interface only,
// unless the operator asks for more and supplies the access token
// themselves; every request needs the access token; pages carry a strict
// Content-Security-Policy and load nothing from another origin; it only
// reads.
package dashboard

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/inventory"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

//go:embed web
var webFS embed.FS

// CookieName is the cookie that keeps the access token after the first
// visit of the URL that carries it.
const CookieName = "agent_tag_dashboard"

// scanTTL is how long one scan answers every request: scanning hashes
// process images, so concurrent browsers and the 5 second refresh share it.
const scanTTL = 2 * time.Second

// maxStale is how long a failing scan keeps being answered with the last good
// one, marked stale; after that the error is shown instead of old news.
const maxStale = 2 * time.Minute

// scanTimeout bounds one scan, which runs detached from the request that
// started it so that a browser that goes away does not fail the others.
const scanTimeout = 30 * time.Second

// scanGrace is how long a request waits for a scan when it can have the
// previous one instead; scanReuse is how old that may be. Both are variables
// so that tests can shorten them.
var (
	scanGrace = 750 * time.Millisecond
	scanReuse = 30 * time.Second
)

// minGzip is the smallest body worth compressing.
const minGzip = 512

// revalidate is the Cache-Control of a successful response: the browser may
// keep it, but asks this server (which checks the token first) before every
// use, and a 304 carries no body.
const revalidate = "private, no-cache"

// csp is the Content-Security-Policy of every response: nothing loads from
// any origin but this one, no inline script or style runs, no framing, no
// form posts.
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; " +
	"font-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; worker-src 'none'; manifest-src 'none'; " +
	"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Source is what the dashboard shows. Functions that are nil show an empty
// page; the files are read again when they change.
type Source struct {
	Version string
	Device  string
	// Home is the state directory, shown in the footer.
	Home string

	Scan    func(ctx context.Context) (*ScanResult, error)
	Tags    func() ([]Tag, error)
	Revoked func() ([]Revoked, error)
	// Approvals reads the requests that wait for a human approval and the
	// approvals in force (nil: the page says how to set them up).
	Approvals ApprovalsFunc

	// LaunchLog is the launch log file (launches.jsonl).
	LaunchLog string
	// Report is a reconcile report (JSON), GatewayLog a gateway log: files
	// named on the command line, "" when not given.
	Report     string
	GatewayLog string
	// Fleet is a directory of reports that hosts drop (package fleet), ""
	// when not given; FleetWindow is how long a host may stay quiet before it
	// counts as silent (0: the default).
	Fleet       string
	FleetWindow time.Duration

	// ActionLog is the action log (actions.jsonl, the tool calls that
	// 'agent-tag hook' records), "" when there is none to read. Inventory
	// reads the agents' configuration as it is now and InventoryBaseline is
	// the baseline file ('agent-tag inventory baseline') to compare it with;
	// both feed the activity timeline of a launch.
	ActionLog         string
	Inventory         func() (*inventory.Inventory, error)
	InventoryBaseline string
}

// Server is the dashboard's HTTP handler.
type Server struct {
	src   Source
	token string
	// hosts are the accepted Host header values; nil accepts any (the
	// dashboard was told to listen beyond loopback, where the name is not
	// known).
	hosts []string

	assets fs.FS
	now    func() time.Time

	// scanMemo, tagsMemo and revokedMemo share one result among concurrent
	// requests for scanTTL.
	scanMemo, tagsMemo, revokedMemo, approvalsMemo memo
	// lastGood is the newest scan that succeeded (read only inside the scan
	// memo's single flight).
	lastGood   *scanPayload
	lastGoodAt time.Time

	fileMu  sync.Mutex
	reports map[string]*cached
	// launches holds the payload of the launch log per limit, valid while the
	// log files keep their size and modification time.
	launchMu sync.Mutex
	launches map[int]*cachedLaunches

	assetMu sync.Mutex
	blobs   map[string]*blob

	fleetOnce sync.Once
	fleetSt   *fleetState

	// scanSeen is the newest scan that succeeded and when, read without
	// waiting by the pages that join a launch to its running agent.
	scanSeen atomic.Pointer[seenScan]
	// tl holds the activity timelines built from the logs.
	tl timelineCache
}

type seenScan struct {
	p  *scanPayload
	at time.Time
}

// cached is a file's payload for the size and modification time it was
// read at.
type cached struct {
	size int64
	mod  time.Time
	blob *blob
}

type cachedLaunches struct {
	sig  string
	blob *blob
}

// blob is a response body with its validator and, once asked for, its gzip
// form. Both are computed once per body, not per request.
type blob struct {
	body []byte
	etag string // strong, of the identity body
	// took is how long the scan behind it ran, for Server-Timing.
	took time.Duration

	once sync.Once
	gz   []byte
}

func newBlob(body []byte) *blob {
	sum := sha256.Sum256(body)
	return &blob{body: body, etag: `"` + hex.EncodeToString(sum[:16]) + `"`}
}

// gzipped returns the compressed body, nil when compressing does not make it
// smaller.
func (b *blob) gzipped() []byte {
	b.once.Do(func() {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		_, _ = zw.Write(b.body)
		if zw.Close() == nil && buf.Len() < len(b.body) {
			b.gz = buf.Bytes()
		}
	})
	return b.gz
}

// memo shares one computed blob among concurrent requests: a request that
// finds it younger than the ttl uses it, one that finds a computation under
// way waits for that, and only otherwise computes.
type memo struct {
	mu     sync.Mutex
	cur    *blob
	at     time.Time
	flight *flight
}

type flight struct {
	done chan struct{}
	b    *blob
	err  error
}

// Where a memo's answer came from, for Server-Timing.
const (
	fromCache  = "cached"
	fromFresh  = "fresh"
	fromShared = "shared"
	// fromRevalidating is an older result, sent because the new one is slow.
	fromRevalidating = "stale-while-revalidate"
)

// get returns the memoized blob if it is younger than opt.TTL. Otherwise it
// starts a computation (detached from this request: it is bounded by
// scanTimeout, not by the browser that happened to ask) or joins the one under
// way, and waits for it. If that takes longer than opt.Grace and an older
// result no more than opt.MaxAge old exists, that is returned instead and the
// computation carries on for the next request: a page never waits on a slow
// scan longer than the grace.
func (m *memo) get(ctx context.Context, now func() time.Time, opt memoOptions, compute func(context.Context) (*blob, error)) (*blob, string, error) {
	m.mu.Lock()
	var old *blob
	if m.cur != nil {
		age := now().Sub(m.at)
		if age < opt.TTL {
			b := m.cur
			m.mu.Unlock()
			return b, fromCache, nil
		}
		if age < opt.MaxAge {
			old = m.cur
		}
	}
	f, started := m.flight, false
	if f == nil {
		f, started = &flight{done: make(chan struct{})}, true
		m.flight = f
		go m.run(ctx, now, f, compute)
	}
	m.mu.Unlock()

	var grace <-chan time.Time
	if old != nil && opt.Grace > 0 {
		t := time.NewTimer(opt.Grace)
		defer t.Stop()
		grace = t.C
	}
	select {
	case <-f.done:
		if started {
			return f.b, fromFresh, f.err
		}
		return f.b, fromShared, f.err
	case <-grace:
		return old, fromRevalidating, nil
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
}

func (m *memo) run(ctx context.Context, now func() time.Time, f *flight, compute func(context.Context) (*blob, error)) {
	f.err = errors.New("the computation did not finish")
	defer func() {
		m.mu.Lock()
		if f.err == nil {
			m.cur, m.at = f.b, now()
		}
		m.flight = nil
		m.mu.Unlock()
		close(f.done)
	}()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), scanTimeout)
	defer cancel()
	f.b, f.err = compute(cctx)
}

// memoOptions say how long a result answers requests (TTL), how long a
// request waits for a new one while it may use the old (Grace), and how old
// that may be (MaxAge).
type memoOptions struct {
	TTL, Grace, MaxAge time.Duration
}

// New returns the handler. token is the access token every request needs;
// hosts are the Host header values to accept (nil: any).
func New(src Source, token string, hosts []string) *Server {
	assets, err := fs.Sub(webFS, "web")
	if err != nil {
		panic(err) // the embedded directory exists
	}
	return &Server{
		src: src, token: token, hosts: hosts, assets: assets, now: time.Now,
		reports: map[string]*cached{}, launches: map[int]*cachedLaunches{}, blobs: map[string]*blob{},
	}
}

// LoopbackHosts returns the Host header values for a dashboard listening on
// the given port of a loopback address.
func LoopbackHosts(port string) []string { return loopbackHosts(port) }

// URL returns the address to open for a dashboard at addr: it carries the
// token, which the first visit turns into a cookie.
func URL(addr, token string) string {
	return "http://" + addr + "/?token=" + url.QueryEscape(token)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	h.Set("Cache-Control", "no-store")

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		deny(w, http.StatusMethodNotAllowed, "the dashboard is read-only")
		return
	}
	if s.hosts != nil && !contains(s.hosts, r.Host) {
		deny(w, http.StatusForbidden, "unexpected Host header: open the dashboard at the address 'agent-tag dashboard' printed")
		return
	}
	// A page of another site must not read the dashboard, even from a
	// browser that holds its cookie.
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		deny(w, http.StatusForbidden, "cross-site request")
		return
	}

	// The first visit: the URL carries the token. Keep it in a cookie and
	// redirect to a URL without it, so it stays out of the history, the
	// address bar and screenshots.
	if q := r.URL.Query().Get("token"); q != "" {
		if r.URL.Path != "/" || !tokenEqual(q, s.token) {
			deny(w, http.StatusUnauthorized, "missing or wrong access token")
			return
		}
		http.SetCookie(w, &http.Cookie{Name: CookieName, Value: s.token, Path: "/", HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode}) //nolint:gosec // Secure is set when the request came over TLS; a plain-HTTP loopback dashboard cannot send a Secure cookie on every browser
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	if !s.authorized(r) {
		h.Set("WWW-Authenticate", `Bearer realm="agent-tag dashboard"`)
		deny(w, http.StatusUnauthorized, "missing or wrong access token: open the URL that 'agent-tag dashboard' printed, which contains it")
		return
	}

	switch r.URL.Path {
	case "/api/meta":
		s.serveMeta(w, r)
	case "/api/frameworks":
		s.sendJSON(w, r, frameworkNames())
	case "/api/scan":
		s.serveScan(w, r)
	case "/api/tags":
		serveList(s, w, r, &s.tagsMemo, s.src.Tags, []Tag{})
	case "/api/revoked":
		serveList(s, w, r, &s.revokedMemo, s.src.Revoked, []Revoked{})
	case "/api/approvals":
		s.serveApprovals(w, r)
	case "/api/launches":
		s.serveLaunches(w, r)
	case "/api/report":
		s.serveFile(w, r, s.src.Report, "report", func(p string) (any, error) { return loadReport(p) })
	case "/api/gateway":
		s.serveGateway(w, r)
	case "/api/timeline":
		s.serveTimeline(w, r)
	case "/api/fleet":
		s.serveFleet(w, r)
	case "/api/fleet/hosts":
		s.serveFleetHosts(w, r)
	case "/api/fleet/host":
		s.serveFleetHost(w, r)
	case "/api/fleet/changes":
		s.serveFleetChanges(w, r)
	default:
		if strings.HasPrefix(r.URL.Path, "/api/") {
			deny(w, http.StatusNotFound, "no such endpoint")
			return
		}
		s.serveAsset(w, r)
	}
}

func (s *Server) authorized(r *http.Request) bool {
	if c, err := r.Cookie(CookieName); err == nil && tokenEqual(c.Value, s.token) {
		return true
	}
	if b, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && tokenEqual(b, s.token) {
		return true
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// deny answers with a plain text reason.
func deny(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintf(w, "%d %s\n\n%s\n", code, http.StatusText(code), msg)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		code, body = http.StatusInternalServerError, []byte(`{"error":"cannot encode the response"}`)
	}
	writeRaw(w, code, body)
}

func writeRaw(w http.ResponseWriter, code int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(body) // the client may be gone
}

func fail(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// acceptsGzip reports whether the client takes a gzip body.
func acceptsGzip(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if !strings.EqualFold(strings.TrimSpace(name), "gzip") {
			continue
		}
		if q, ok := strings.CutPrefix(strings.ReplaceAll(strings.ToLower(params), " ", ""), "q="); ok {
			if f, err := strconv.ParseFloat(q, 64); err == nil && f <= 0 {
				return false
			}
		}
		return true
	}
	return false
}

// etagMatch reports whether an If-None-Match header names etag (weak
// comparison, as for GET).
func etagMatch(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimPrefix(strings.TrimSpace(part), "W/")
		if part == "*" || part == etag {
			return true
		}
	}
	return false
}

// send answers 200 with b, or 304 when the client already holds it. It runs
// only after the token check: an unauthenticated request never reaches it, so
// it never gets a 304 or a body, whatever validator it sends.
//
// The browser may keep the body but must ask before using it (no-cache), so
// the token and cookie checks run on every use; the ETag makes the answer to
// that question a few bytes when nothing changed. Text is sent gzipped to the
// clients that accept it, under its own validator.
func (s *Server) send(w http.ResponseWriter, r *http.Request, ctype string, b *blob, timing string) {
	h := w.Header()
	h.Set("Cache-Control", revalidate)
	h.Set("Vary", "Accept-Encoding, Cookie, Authorization")
	if timing != "" {
		h.Set("Server-Timing", timing)
	}
	body, etag := b.body, b.etag
	if len(b.body) >= minGzip && acceptsGzip(r) {
		if gz := b.gzipped(); gz != nil {
			body, etag = gz, strings.TrimSuffix(b.etag, `"`)+`-gz"`
			h.Set("Content-Encoding", "gzip")
		}
	}
	h.Set("ETag", etag)
	if etagMatch(r.Header.Get("If-None-Match"), etag) {
		h.Del("Content-Encoding")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", ctype)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body) //nolint:gosec // the body is the server's own JSON, HTML and JS, built from escaped data and sent under a CSP that forbids inline script; the client may be gone
	}
}

const jsonType = "application/json; charset=utf-8"

func (s *Server) sendJSON(w http.ResponseWriter, r *http.Request, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	s.send(w, r, jsonType, newBlob(body), "")
}

// metaPayload tells the page what this dashboard can show.
type metaPayload struct {
	Version    string `json:"version"`
	Device     string `json:"device"`
	Home       string `json:"home"`
	LaunchLog  string `json:"launch_log"`
	Report     string `json:"report,omitempty"`
	GatewayLog string `json:"gateway_log,omitempty"`
	Fleet      string `json:"fleet,omitempty"`
	// FleetWindow is the silent-after window of the fleet pages, in seconds.
	FleetWindow int64  `json:"fleet_window,omitempty"`
	Time        string `json:"time"`
}

func fleetWindowSeconds(s *Server) int64 {
	if s.src.Fleet == "" {
		return 0
	}
	return int64(s.fleetWindow() / time.Second)
}

func (s *Server) serveMeta(w http.ResponseWriter, r *http.Request) {
	s.sendJSON(w, r, metaPayload{
		Version: s.src.Version, Device: s.src.Device, Home: s.src.Home, LaunchLog: s.src.LaunchLog,
		Report: s.src.Report, GatewayLog: s.src.GatewayLog, Time: s.now().UTC().Format(time.RFC3339),
		Fleet: s.src.Fleet, FleetWindow: fleetWindowSeconds(s),
	})
}

type scanPayload struct {
	Time      string           `json:"time"`
	Device    string           `json:"device"`
	TookMS    int64            `json:"took_ms"`
	Counts    reconcile.Counts `json:"counts"`
	Agents    []Agent          `json:"agents"`
	Launchers []reconcile.Row  `json:"launchers"`
	Problems  []string         `json:"problems"`
	Notes     []string         `json:"notes"`
	// Stale is set when the scan that was due failed and this is the last
	// good one, StaleError says why; both are absent on a current scan.
	Stale      bool   `json:"stale,omitempty"`
	StaleError string `json:"stale_error,omitempty"`
}

// serveScan answers with a scan at most scanTTL old. Requests that arrive
// while one runs wait for it and share its result; the scan runs apart from
// the request that started it. If a scan fails, the last good one is served
// for up to maxStale, marked stale.
func (s *Server) serveScan(w http.ResponseWriter, r *http.Request) {
	if s.src.Scan == nil {
		fail(w, http.StatusNotFound, errors.New("this dashboard has no scanner"))
		return
	}
	b, from, err := s.scanMemo.get(r.Context(), s.now, memoOptions{TTL: scanTTL, Grace: scanGrace, MaxAge: scanReuse}, s.computeScan)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	s.send(w, r, jsonType, b, fmt.Sprintf(`scan;dur=%d;desc="%s"`, b.took.Milliseconds(), from))
}

// Warm starts a scan in the background if none is current, so that the
// first page load finds one (the first scan hashes every agent image, which
// can take a while). It is safe to call at any time.
func (s *Server) Warm() {
	if f := s.fleet(); f != nil {
		go func() { _, _ = f.current(s.now().UTC()) }()
	}
	if s.src.Scan == nil {
		return
	}
	go func() {
		_, _, _ = s.scanMemo.get(context.Background(), s.now, memoOptions{TTL: scanTTL}, s.computeScan)
	}()
}

func (s *Server) computeScan(ctx context.Context) (*blob, error) {
	start := s.now()
	p, err := s.buildScan(ctx, start)
	if err != nil {
		if s.lastGood != nil && s.now().Sub(s.lastGoodAt) < maxStale {
			stale := *s.lastGood
			stale.Stale, stale.StaleError = true, err.Error()
			if body, merr := json.Marshal(stale); merr == nil {
				b := newBlob(body)
				b.took = s.now().Sub(start)
				return b, nil
			}
		}
		return nil, err
	}
	body, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	s.lastGood, s.lastGoodAt = p, s.now()
	s.scanSeen.Store(&seenScan{p: p, at: s.lastGoodAt})
	b := newBlob(body)
	b.took = time.Duration(p.TookMS) * time.Millisecond
	return b, nil
}

func (s *Server) buildScan(ctx context.Context, start time.Time) (*scanPayload, error) {
	res, err := s.src.Scan(ctx)
	if err != nil {
		return nil, err
	}
	agents, launchers := Group(res.Report, res.PPID)
	annotateEnforcement(agents, res.Enforced)
	problems, notes := res.Report.Problems, res.Notes
	if problems == nil {
		problems = []string{}
	}
	if notes == nil {
		notes = []string{}
	}
	return &scanPayload{
		Time: res.Time.UTC().Format(time.RFC3339), Device: res.Device, TookMS: s.now().Sub(start).Milliseconds(),
		Counts: res.Report.Counts, Agents: agents, Launchers: launchers, Problems: problems, Notes: notes,
	}, nil
}

// serveList answers with the list fn returns, shared among requests for
// scanTTL.
func serveList[T any](s *Server, w http.ResponseWriter, r *http.Request, m *memo, fn func() ([]T, error), empty []T) {
	if fn == nil {
		s.sendJSON(w, r, empty)
		return
	}
	b, _, err := m.get(r.Context(), s.now, memoOptions{TTL: scanTTL}, func(context.Context) (*blob, error) {
		v, err := fn()
		if err != nil {
			return nil, err
		}
		if v == nil {
			v = empty
		}
		body, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return newBlob(body), nil
	})
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	s.send(w, r, jsonType, b, "")
}

func (s *Server) serveLaunches(w http.ResponseWriter, r *http.Request) {
	limit := defaultLaunches
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxLaunches {
			fail(w, http.StatusBadRequest, fmt.Errorf("limit must be 1 to %d", maxLaunches))
			return
		}
		limit = n
	}
	if s.src.LaunchLog == "" {
		s.sendJSON(w, r, &LaunchesPayload{Records: nil})
		return
	}
	// The log is read again only when it (or its rotated half) changed.
	sig := fileSig(s.src.LaunchLog, s.src.LaunchLog+".1")
	s.launchMu.Lock()
	defer s.launchMu.Unlock()
	if c := s.launches[limit]; c != nil && c.sig == sig {
		s.send(w, r, jsonType, c.blob, "")
		return
	}
	p, err := readLaunches(s.src.LaunchLog, limit)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	body, err := json.Marshal(p)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	b := newBlob(body)
	if len(s.launches) >= 8 {
		clear(s.launches)
	}
	s.launches[limit] = &cachedLaunches{sig: sig, blob: b}
	s.send(w, r, jsonType, b, "")
}

// fileSig names the state of files by size and modification time; "" when
// one cannot be told (the read then reports the problem).
func fileSig(paths ...string) string {
	var sb strings.Builder
	for _, p := range paths {
		fi, err := os.Stat(p)
		switch {
		case errors.Is(err, os.ErrNotExist):
			sb.WriteString("-;")
		case err != nil:
			return ""
		default:
			fmt.Fprintf(&sb, "%d,%d;", fi.Size(), fi.ModTime().UnixNano())
		}
	}
	return sb.String()
}

// serveFile answers with the payload of a file named on the command line,
// read again only when its size or modification time changed. The file is
// never chosen by the request.
func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, path, what string, load func(string) (any, error)) {
	s.serveFileAs(w, r, path, what, "", load)
}

// serveGateway answers the gateway log: its newest requests, or with ?summary=1 only what the whole log adds up
// to. The Overview polls every few seconds and needs the totals alone, so it does not carry the requests along.
func (s *Server) serveGateway(w http.ResponseWriter, r *http.Request) {
	load := func(p string) (any, error) { return loadGatewayAt(p, s.now()) }
	variant := ""
	if r.URL.Query().Get("summary") == "1" {
		variant = "summary"
		load = func(p string) (any, error) {
			g, err := loadGatewayAt(p, s.now())
			if err != nil {
				return nil, err
			}
			return g.Totals(), nil
		}
	}
	s.serveFileAs(w, r, s.src.GatewayLog, "gateway log", variant, load)
}

// serveFileAs is serveFile with a variant of the file's payload: each variant is cached by itself.
func (s *Server) serveFileAs(w http.ResponseWriter, r *http.Request, path, what, variant string, load func(string) (any, error)) {
	if path == "" {
		fail(w, http.StatusNotFound, fmt.Errorf("no %s was given: start the dashboard with its flag", what))
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, fmt.Errorf("cannot read the %s: %w", what, err))
		return
	}
	s.fileMu.Lock()
	defer s.fileMu.Unlock()
	key := path + "\x00" + variant
	if c := s.reports[key]; c != nil && c.size == fi.Size() && c.mod.Equal(fi.ModTime()) {
		s.send(w, r, jsonType, c.blob, "")
		return
	}
	v, err := load(path)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, fmt.Errorf("cannot read the %s: %w", what, err))
		return
	}
	body, err := json.Marshal(v)
	if err != nil {
		fail(w, http.StatusInternalServerError, err)
		return
	}
	b := newBlob(body)
	s.reports[key] = &cached{size: fi.Size(), mod: fi.ModTime(), blob: b}
	s.send(w, r, jsonType, b, "")
}

// assetTypes are the embedded file types and what they are served as.
var assetTypes = map[string]string{
	".html": "text/html; charset=utf-8",
	".css":  "text/css; charset=utf-8",
	".js":   "text/javascript; charset=utf-8",
	".svg":  "image/svg+xml",
}

// assetName matches the embedded files: a flat name, never a path.
var assetName = regexp.MustCompile(`^[a-z][a-z0-9-]*\.(html|css|js|svg)$`)

// asset returns the embedded file name as a blob (its hash is its ETag),
// nil when there is none.
func (s *Server) asset(name string) *blob {
	s.assetMu.Lock()
	defer s.assetMu.Unlock()
	if b := s.blobs[name]; b != nil {
		return b
	}
	data, err := fs.ReadFile(s.assets, name)
	if err != nil {
		return nil
	}
	b := newBlob(data)
	s.blobs[name] = b
	return b
}

func (s *Server) serveAsset(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	if !assetName.MatchString(name) {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	b := s.asset(name)
	if b == nil {
		deny(w, http.StatusNotFound, "not found")
		return
	}
	if name == "index.html" {
		// The page asks for a scan a moment after it loads; start it now.
		s.Warm()
	}
	s.send(w, r, assetTypes[path.Ext(name)], b, "")
}

// frameworkNames returns the names of every framework id of the mapping (MITRE
// ATLAS, OWASP Agentic, LLM and NHI Top 10), by id: the detail view of an agent
// shows them next to the ids its rows carry (/api/frameworks).
func frameworkNames() map[string]string {
	d := framework.Default()
	names := map[string]string{}
	for id, t := range d.Items.ATLAS.Techniques {
		names[id] = t.Name
	}
	for _, m := range []map[string]string{d.Items.ATLAS.Mitigations, d.Items.Agentic, d.Items.LLM, d.Items.NHI} {
		for id, n := range m {
			names[id] = n
		}
	}
	return names
}
