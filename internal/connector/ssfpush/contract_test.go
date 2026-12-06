package ssfpush_test

// Contract tests of the "ssf-push" target against an httptest server that
// replays the RFC 8935 push delivery shapes: POST with Content-Type
// application/secevent+jwt and the SET as the body; 202 Accepted; 400 with
// {"err": ..., "description": ...}; 5xx and 429 retried with the same SET.

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/ssfpush"
)

const (
	bearer = "5f2a9c41d07be3a815c0b1d2e3f4a5b6"
	setTok = "eyJ0eXAiOiJzZWNldmVudCtqd3QiLCJhbGciOiJFZERTQSJ9.eyJqdGkiOiJhYmMifQ.c2ln"
)

type receiver struct {
	srv *httptest.Server

	mu      sync.Mutex
	answers []int
	reqs    []req
}

type req struct {
	Method, Auth, ContentType, Accept string
	Body                              string
}

func newReceiver(t *testing.T, answers ...int) *receiver {
	r := &receiver{answers: answers}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, hr *http.Request) {
		b, _ := io.ReadAll(hr.Body)
		r.mu.Lock()
		defer r.mu.Unlock()
		r.reqs = append(r.reqs, req{hr.Method, hr.Header.Get("Authorization"), hr.Header.Get("Content-Type"), hr.Header.Get("Accept"), string(b)})
		st := http.StatusAccepted
		if len(r.answers) > 0 {
			st, r.answers = r.answers[0], r.answers[1:]
		}
		switch st {
		case http.StatusBadRequest:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(st)
			_ = json.NewEncoder(w).Encode(map[string]string{"err": "invalid_key", "description": "the signature does not verify"})
		case http.StatusServiceUnavailable, http.StatusTooManyRequests:
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(st)
		default:
			w.WriteHeader(st)
		}
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *receiver) requests() []req {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]req(nil), r.reqs...)
}

func target(t *testing.T, url string, token bool) (connector.SignalTarget, *connectortest.Sleeps) {
	t.Helper()
	env, sl := connectortest.Env(t, "idp-signals")
	cfg := map[string]any{"type": ssfpush.Type, "url": url}
	if token {
		t.Setenv("SSF_PUSH_TOKEN", bearer)
		cfg["token"] = "env:SSF_PUSH_TOKEN"
	}
	raw, _ := json.Marshal(cfg)
	tg, err := ssfpush.NewTarget(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return tg, sl
}

func TestSETPushDelivers(t *testing.T) {
	rc := newReceiver(t)
	tg, _ := target(t, rc.srv.URL+"/ssf/events", true)
	if err := tg.Deliver(context.Background(), []byte(setTok), "abc"); err != nil {
		t.Fatal(err)
	}
	got := rc.requests()
	if len(got) != 1 {
		t.Fatalf("%d requests, want exactly one", len(got))
	}
	r := got[0]
	if r.Method != http.MethodPost || r.ContentType != "application/secevent+jwt" || r.Accept != "application/json" || r.Auth != "Bearer "+bearer || r.Body != setTok {
		t.Errorf("request %+v", r)
	}
}

func TestSETPushWithoutAToken(t *testing.T) {
	rc := newReceiver(t)
	tg, _ := target(t, rc.srv.URL, false)
	if err := tg.Deliver(context.Background(), []byte(setTok), "abc"); err != nil {
		t.Fatal(err)
	}
	if got := rc.requests(); len(got) != 1 || got[0].Auth != "" {
		t.Errorf("requests %+v", got)
	}
}

// TestSETPushRetriesServerErrors: a 5xx and a 429 are sent again, with the same
// SET, after the wait the receiver names; 202 ends it.
func TestSETPushRetriesServerErrors(t *testing.T) {
	rc := newReceiver(t, http.StatusInternalServerError, http.StatusServiceUnavailable, http.StatusTooManyRequests)
	tg, sl := target(t, rc.srv.URL, true)
	if err := tg.Deliver(context.Background(), []byte(setTok), "abc"); err != nil {
		t.Fatal(err)
	}
	got := rc.requests()
	if len(got) != 4 {
		t.Fatalf("%d requests, want 4 (three failures and the success)", len(got))
	}
	for i, r := range got {
		if r.Body != setTok {
			t.Errorf("request %d carries another body: %q", i, r.Body)
		}
	}
	if len(sl.All()) != 3 {
		t.Errorf("waits %v", sl.All())
	}
}

// TestSETPushDoesNotRetryRefusals: a 400 is the receiver refusing the SET, and
// the error carries its words; a 403 is not retried either, and a 401 only once
// (the connector client asks again after a rejected credential, in case a token
// expired; a static bearer token cannot change).
func TestSETPushDoesNotRetryRefusals(t *testing.T) {
	for _, st := range []int{http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden} {
		rc := newReceiver(t, st, st)
		want := 1
		if st == http.StatusUnauthorized {
			want = 2
		}
		tg, _ := target(t, rc.srv.URL, true)
		err := tg.Deliver(context.Background(), []byte(setTok), "abc")
		if err == nil {
			t.Fatalf("%d: no error", st)
		}
		if got := connector.StatusOf(err); got != st {
			t.Errorf("%d: status %d in %v", st, got, err)
		}
		if n := len(rc.requests()); n != want {
			t.Errorf("%d: %d requests, want %d", st, n, want)
		}
		if st == http.StatusBadRequest && !strings.Contains(err.Error(), "invalid_key") {
			t.Errorf("the receiver's err is not in %v", err)
		}
		if strings.Contains(err.Error(), bearer) {
			t.Errorf("the token is in the error: %v", err)
		}
	}
}

func TestSETPushGivesUp(t *testing.T) {
	answers := make([]int, 20)
	for i := range answers {
		answers[i] = http.StatusBadGateway
	}
	rc := newReceiver(t, answers...)
	tg, _ := target(t, rc.srv.URL, true)
	err := tg.Deliver(context.Background(), []byte(setTok), "abc")
	if err == nil || !strings.Contains(err.Error(), "gave up") {
		t.Fatalf("got %v", err)
	}
	if n := len(rc.requests()); n != connector.DefaultAttempts {
		t.Errorf("%d requests, want %d", n, connector.DefaultAttempts)
	}
}

func TestSETPushConfiguration(t *testing.T) {
	env, _ := connectortest.Env(t, "idp")
	for name, cfg := range map[string]string{
		"no url":         `{"type":"ssf-push"}`,
		"plain http":     `{"type":"ssf-push","url":"http://receiver.example.com/events"}`,
		"unknown member": `{"type":"ssf-push","url":"https://receiver.example.com/events","tokn":"x"}`,
		"literal token":  `{"type":"ssf-push","url":"https://receiver.example.com/events","token":"abc123"}`,
		"unset token":    `{"type":"ssf-push","url":"https://receiver.example.com/events","token":"env:SSF_UNSET_TOKEN"}`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ssfpush.NewTarget(json.RawMessage(cfg), env); err == nil {
				t.Error("built")
			}
		})
	}
	tg, _ := target(t, "https://receiver.example.com/events", true)
	if err := tg.Check(context.Background()); !errors.Is(err, connector.ErrUnverifiable) {
		t.Errorf("check: %v", err)
	}
}
