package authzen

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// Decider answers one evaluation. It decides from the request alone: the
// server calls it once per evaluation, possibly concurrently.
type Decider interface {
	Decide(ctx context.Context, r Request) Decision
}

// DeciderFunc is a Decider that is a function.
type DeciderFunc func(ctx context.Context, r Request) Decision

// Decide calls f.
func (f DeciderFunc) Decide(ctx context.Context, r Request) Decision { return f(ctx, r) }

// ServerConfig configures the handler of a PDP.
type ServerConfig struct {
	// Decider answers the evaluations. Required.
	Decider Decider
	// Issuer is the PDP identifier published in the metadata document
	// (policy_decision_point) and the base of its endpoint URLs, such as
	// "https://pdp.example.com". When empty the handler derives it from the
	// request (the scheme of its connection and its Host).
	Issuer string
	// Token, when set, is the bearer token a PEP must present to the
	// evaluation endpoints (the spec's sender authentication); the metadata
	// document is public. Empty serves everyone who can reach the listener.
	Token string
	// MaxEvaluations bounds the evaluations of one request (default 100).
	MaxEvaluations int
	// MaxBody bounds the request body (default 1 MiB).
	MaxBody int64
}

// Default limits of a server.
const (
	DefaultMaxEvaluations = 100
	DefaultMaxBody        = 1 << 20
)

type server struct{ ServerConfig }

// NewServer returns the handler of a PDP: POST /access/v1/evaluation,
// POST /access/v1/evaluations and GET /.well-known/authzen-configuration.
func NewServer(cfg ServerConfig) (http.Handler, error) {
	if cfg.Decider == nil {
		return nil, errors.New("authzen: a server needs a decider")
	}
	if cfg.MaxEvaluations <= 0 {
		cfg.MaxEvaluations = DefaultMaxEvaluations
	}
	if cfg.MaxBody <= 0 {
		cfg.MaxBody = DefaultMaxBody
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	s := &server{cfg}
	mux := http.NewServeMux()
	mux.HandleFunc(PathEvaluation, s.evaluation)
	mux.HandleFunc(PathEvaluations, s.evaluations)
	mux.HandleFunc(PathMetadata, s.metadata)
	return mux, nil
}

// fail answers with an error as the spec's table has it: the status and a
// message string.
func fail(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg+"\n")
}

func reply(w http.ResponseWriter, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		fail(w, http.StatusInternalServerError, "the answer cannot be encoded")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	_, _ = w.Write(buf.Bytes())
}

// gate checks the method, the sender and the request identifier, and reads the
// body into v. It reports false after it has answered.
func (s *server) gate(w http.ResponseWriter, r *http.Request, v any) bool {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		fail(w, http.StatusMethodNotAllowed, "use POST")
		return false
	}
	if s.Token != "" {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		// Compare digests, so that the comparison does not depend on the length.
		a, b := sha256.Sum256([]byte(got)), sha256.Sum256([]byte(s.Token))
		if !ok || subtle.ConstantTimeCompare(a[:], b[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="agent-tag"`)
			fail(w, http.StatusUnauthorized, "a bearer token is required")
			return false
		}
	}
	if id := r.Header.Get("X-Request-ID"); id != "" {
		if len(id) > 128 || strings.ContainsFunc(id, func(c rune) bool { return c < 0x20 || c > 0x7e }) {
			fail(w, http.StatusBadRequest, "X-Request-ID is not a printable string of at most 128 characters")
			return false
		}
		w.Header().Set("X-Request-ID", id)
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.MaxBody))
	if err != nil {
		fail(w, http.StatusBadRequest, "the request body cannot be read or is larger than the limit")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	// Unknown members are ignored, as the spec has it (forward compatibility).
	if err := dec.Decode(v); err != nil {
		fail(w, http.StatusBadRequest, "the request is not a JSON object of the Authorization API")
		return false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		fail(w, http.StatusBadRequest, "the request body has more than one JSON value")
		return false
	}
	return true
}

func (s *server) evaluation(w http.ResponseWriter, r *http.Request) {
	var req Request
	if !s.gate(w, r, &req) {
		return
	}
	if err := req.Validate(); err != nil {
		fail(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), ErrBadRequest.Error()+": "))
		return
	}
	reply(w, s.decide(r.Context(), req))
}

func (s *server) evaluations(w http.ResponseWriter, r *http.Request) {
	var req Evaluations
	if !s.gate(w, r, &req) {
		return
	}
	if len(req.Evaluations) > s.MaxEvaluations {
		fail(w, http.StatusBadRequest, "more evaluations than the limit of "+strconv.Itoa(s.MaxEvaluations))
		return
	}
	sem, err := req.Semantic()
	if err != nil {
		fail(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), ErrBadRequest.Error()+": "))
		return
	}
	reqs, err := req.Resolve()
	if err != nil {
		fail(w, http.StatusBadRequest, strings.TrimPrefix(err.Error(), ErrBadRequest.Error()+": "))
		return
	}
	// Without an evaluations array the request is a single evaluation and the
	// answer has the shape of one (backwards compatible, spec "Access
	// Evaluations API Request").
	if len(req.Evaluations) == 0 {
		reply(w, s.decide(r.Context(), reqs[0]))
		return
	}
	out := EvaluationsResponse{Evaluations: make([]Decision, 0, len(reqs))}
	for _, q := range reqs {
		d := s.decide(r.Context(), q)
		out.Evaluations = append(out.Evaluations, d)
		if (sem == SemanticDenyOnFirstDeny && !d.Decision) || (sem == SemanticPermitOnFirstPermit && d.Decision) {
			break
		}
	}
	reply(w, out)
}

// decide asks the decider. A decider that does not answer in time or panics
// is the server's problem, not a permit: the answer is a denial.
func (s *server) decide(ctx context.Context, r Request) (d Decision) {
	defer func() {
		if recover() != nil {
			d = Decision{Context: map[string]any{"reason": "the policy decision point failed"}}
		}
	}()
	return s.Decider.Decide(ctx, r)
}

func (s *server) metadata(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		fail(w, http.StatusMethodNotAllowed, "use GET")
		return
	}
	base := s.Issuer
	if base == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	w.Header().Set("Cache-Control", "max-age=300")
	reply(w, Metadata{
		PolicyDecisionPoint:       base,
		AccessEvaluationEndpoint:  base + PathEvaluation,
		AccessEvaluationsEndpoint: base + PathEvaluations,
	})
}
