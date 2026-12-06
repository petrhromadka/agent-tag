package ssf

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// ListenLoopback opens a TCP listener on a loopback address: the transmitter
// and receiver endpoints are never open to a network (put a TLS terminator in
// front of them to serve one).
func ListenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("%q: want host:port, for example 127.0.0.1:8935", addr)
	}
	ip := net.ParseIP(host)
	if (ip == nil || !ip.IsLoopback()) && !strings.EqualFold(host, "localhost") {
		return nil, fmt.Errorf("%q is not a loopback address: the endpoint listens on 127.0.0.1 or ::1 only; terminate TLS in front of it to serve a network", addr)
	}
	return (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
}

// Metadata is the transmitter configuration metadata of SSF 1.0 (section 7),
// which a receiver reads at {issuer}/.well-known/ssf-configuration. agent-tag
// has no stream management API: the streams are in the configuration file, so
// the metadata names the issuer, the keys and the delivery methods only.
type Metadata struct {
	SpecVersion string   `json:"spec_version"`
	Issuer      string   `json:"issuer"`
	JWKSURI     string   `json:"jwks_uri"`
	Delivery    []string `json:"delivery_methods_supported"`
}

// Metadata builds the document of a transmitter configuration.
func (t *Transmitter) Metadata() Metadata {
	m := Metadata{SpecVersion: SpecVersion, Issuer: t.Issuer, JWKSURI: t.JWKSURI}
	if m.JWKSURI == "" {
		m.JWKSURI = strings.TrimRight(t.Issuer, "/") + "/" + JWKSName
	}
	push, poll := false, false
	for _, r := range t.Receivers {
		push = push || r.Delivery == DeliverPush
		poll = poll || r.Delivery == DeliverPoll
	}
	if push {
		m.Delivery = append(m.Delivery, DeliveryPush)
	}
	if poll {
		m.Delivery = append(m.Delivery, DeliveryPoll)
	}
	if m.Delivery == nil {
		m.Delivery = []string{}
	}
	return m
}

// WellKnownPath is the path of the metadata for an issuer: SSF 1.0 inserts
// /.well-known/ssf-configuration between the host and the path of the issuer.
func WellKnownPath(issuer string) string {
	rest := strings.TrimPrefix(issuer, "https://")
	_, path, _ := strings.Cut(rest, "/")
	path = strings.Trim(path, "/")
	if path == "" {
		return "/" + WellKnown
	}
	return "/" + WellKnown + "/" + path
}

// Server is the transmitter's poll endpoint (RFC 8936) and the metadata and
// key set it serves, for 'agent-tag ssf serve'.
type Server struct {
	Home   Home
	Config *Config
	Signer *Signer
	// Bearer returns the token a poll receiver authenticates with.
	Bearer func(Stream) (string, error)
	// OnPoll is told what a poll did: the receiver, the jtis it acknowledged
	// and the errors it reported.
	OnPoll func(receiver string, acked []string, errs map[string]PollErr)
	// Logf reports problems; nil is quiet.
	Logf func(format string, args ...any)
}

// PollErr is an error a poller reports for a SET it could not use (RFC 8936,
// setErrs).
type PollErr struct {
	Err         string `json:"err"`
	Description string `json:"description,omitempty"`
}

// maxPollBody bounds a poll request.
const maxPollBody = 1 << 20

// Handler serves the metadata at its well-known path, the key set at
// /.well-known/ssf-jwks.json and the poll endpoint of each poll receiver at
// /ssf/poll/<receiver>.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	t := s.Config.Transmitter
	mux.HandleFunc("GET "+WellKnownPath(t.Issuer), func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, t.Metadata())
	})
	mux.HandleFunc("GET /"+JWKSName, func(w http.ResponseWriter, _ *http.Request) {
		b, err := JWKS(s.Signer)
		if err != nil {
			http.Error(w, "no keys", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /ssf/poll/{receiver}", s.poll)
	return mux
}

func (s *Server) stream(name string) (Stream, bool) {
	for _, r := range s.Config.Transmitter.Receivers {
		if r.Name == name && r.Delivery == DeliverPoll {
			return r, true
		}
	}
	return Stream{}, false
}

func (s *Server) poll(w http.ResponseWriter, r *http.Request) {
	st, ok := s.stream(r.PathValue("receiver"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	want, err := s.Bearer(st)
	if err != nil {
		s.logf("poll receiver %s: %v", st.Name, err)
		http.Error(w, "the transmitter cannot read the receiver's token", http.StatusInternalServerError)
		return
	}
	got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		w.Header().Set("WWW-Authenticate", "Bearer")
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req struct {
		// returnImmediately and the other members of RFC 8936 are accepted and
		// ignored: the answer is always immediate.
		MaxEvents *int               `json:"maxEvents"`
		Ack       []string           `json:"ack"`
		SetErrs   map[string]PollErr `json:"setErrs"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPollBody+1))
	if err != nil || len(body) > maxPollBody {
		http.Error(w, "request too large", http.StatusBadRequest)
		return
	}
	if len(strings.TrimSpace(string(body))) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "the request is not JSON", http.StatusBadRequest)
			return
		}
	}
	dir := s.Home.OutDir(st.Name)
	// Acknowledged SETs, and SETs the poller could not use, leave the queue.
	for _, jti := range req.Ack {
		s.drop(dir, jti)
	}
	for jti := range req.SetErrs {
		s.drop(dir, jti)
	}
	if s.OnPoll != nil && (len(req.Ack) > 0 || len(req.SetErrs) > 0) {
		s.OnPoll(st.Name, req.Ack, req.SetErrs)
	}
	limit := 100
	if req.MaxEvents != nil && *req.MaxEvents >= 0 {
		limit = min(*req.MaxEvents, 1000)
	}
	files, _ := safefile.List(dir, "", ".jws")
	sort.SliceStable(files, func(i, j int) bool { return modTime(files[i]).Before(modTime(files[j])) })
	sets := map[string]string{}
	for _, f := range files {
		if len(sets) >= limit {
			break
		}
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		set, err := ParseSET(string(b))
		if err != nil {
			continue
		}
		sets[set.JTI] = set.Compact
	}
	writeJSON(w, http.StatusOK, map[string]any{"sets": sets, "moreAvailable": len(files) > len(sets)})
}

func modTime(path string) time.Time {
	if info, err := os.Stat(path); err == nil {
		return info.ModTime()
	}
	return time.Time{}
}

// drop removes the queued SET of a jti. The jti is the receiver's word, so it
// is never made into a path: the queue is listed and the file whose name it
// equals is the one removed.
func (s *Server) drop(dir, jti string) {
	if !validJTI(jti) {
		return
	}
	files, err := safefile.List(dir, "", ".jws")
	if err != nil {
		return
	}
	for _, f := range files {
		if filepath.Base(f) == jti+".jws" {
			_ = os.Remove(f)
		}
	}
}

// validJTI is the shape of the jti this package makes: lowercase hex.
func validJTI(jti string) bool {
	if jti == "" || len(jti) > 64 {
		return false
	}
	for _, c := range jti {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// Push is the receiver's push endpoint (RFC 8935).
type Push struct {
	Receiver *Receiver
	// Bearer, when not empty, is the token a transmitter pushes with.
	Bearer string
	// OnResult is told what became of each SET: accepted or the error.
	OnResult func(compact string, acc *Accepted, err error)
}

// Handler accepts POST requests of one SET: 202 Accepted when the SET is
// valid (a SET that revokes is kept), 400 with the err and description of RFC
// 8935 section 2.4 when it is not.
func (p *Push) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		if p.Bearer != "" {
			got, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if subtle.ConstantTimeCompare([]byte(got), []byte(p.Bearer)) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				writeJSON(w, http.StatusUnauthorized, map[string]string{"err": "authentication_failed", "description": "the bearer token is missing or wrong"})
				return
			}
		}
		if ct, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";"); strings.TrimSpace(strings.ToLower(ct)) != ContentType {
			writeJSON(w, http.StatusBadRequest, map[string]string{"err": "invalid_request", "description": "the Content-Type is not " + ContentType})
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxSETSize+1))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"err": "invalid_request", "description": "the body cannot be read"})
			return
		}
		compact := strings.TrimSpace(string(body))
		acc, err := p.Receiver.Accept(compact)
		if p.OnResult != nil {
			p.OnResult(compact, acc, err)
		}
		var rej *RejectError
		switch {
		case errors.As(err, &rej):
			writeJSON(w, http.StatusBadRequest, map[string]string{"err": rej.PushError(), "description": rej.Detail})
		case err != nil:
			http.Error(w, "the receiver could not keep the SET", http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	})
}

// CheckURL refuses a poll or push URL that is not https (plain http only to a
// loopback address).
func CheckURL(raw string) error { return connector.CheckScheme(raw) }
