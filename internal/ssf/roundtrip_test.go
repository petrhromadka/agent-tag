package ssf_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/ssf"
)

// pushTo posts a SET like the ssf-push connector does (one POST, the SET as the
// body) and returns the status and the body.
func pushTo(t *testing.T, url, set string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, url, strings.NewReader(set))
	req.Header.Set("Content-Type", ssf.ContentType)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func occurrence() ssf.Occurrence {
	return ssf.Occurrence{Kind: ssf.KindStop, TagID: testTag, LaunchID: testLaunch, Reason: "revoked", At: base}
}

// TestSETPushRoundTrip: a transmitter pushes to a receiver's endpoint over HTTP
// (RFC 8935), and the SET that revokes is kept and read back as a revocation.
func TestSETPushRoundTrip(t *testing.T) {
	var mu sync.Mutex
	var results []error
	w := newWorld(t, edSigner(t), []ssf.Stream{{Name: "idp", Audience: testAudience, Delivery: ssf.DeliverPush, Target: "idp-push"}}, false)
	rx := httptest.NewServer((&ssf.Push{Receiver: w.rx, OnResult: func(_ string, _ *ssf.Accepted, err error) {
		mu.Lock()
		results = append(results, err)
		mu.Unlock()
	}}).Handler())
	defer rx.Close()
	var sent []string
	w.tx.Push = func(_ context.Context, _ ssf.Stream, set []byte, _ string) error {
		sent = append(sent, string(set))
		code, body := pushTo(t, rx.URL, string(set))
		if code != http.StatusAccepted {
			return errors.New(body)
		}
		return nil
	}
	got := w.tx.Emit(context.Background(), occurrence())
	if len(got) != 1 || got[0].Outcome != ssf.OutcomeDelivered || got[0].Event != ssf.NameSessionRevoked {
		t.Fatalf("emit: %+v", got)
	}
	st := ssf.ReadState(w.rxHome, w.rx.Config, base.Add(time.Minute))
	if len(st.Entries) != 1 || len(st.Problems) != 0 {
		t.Fatalf("state: %+v", st)
	}
	e := st.Entries[0]
	if e.Event != ssf.NameSessionRevoked || e.Issuer != testIssuer || e.Revokes != ssf.RevokesSession || e.Transmitter != "agents" {
		t.Errorf("entry %+v", e)
	}
	if e.Label() != "SSF: session-revoked from "+testIssuer {
		t.Errorf("label %q", e.Label())
	}
	// The same SET again is a replay.
	code, body := pushTo(t, rx.URL, sent[0])
	if code != http.StatusBadRequest || !strings.Contains(body, `"invalid_request"`) || !strings.Contains(body, "seen before") {
		t.Errorf("replay: %d %s", code, body)
	}
	// A request that is not a SET.
	if code, _ := pushTo(t, rx.URL, "garbage"); code != http.StatusBadRequest {
		t.Errorf("garbage: %d", code)
	}
	req, _ := http.NewRequest(http.MethodPost, rx.URL, strings.NewReader(sent[0]))
	req.Header.Set("Content-Type", "application/json")
	if code, err := status(http.DefaultClient.Do(req)); err != nil || code != http.StatusBadRequest {
		t.Errorf("wrong content type: %d %v", code, err)
	}
	if code, err := status(http.Get(rx.URL)); err != nil || code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d %v", code, err)
	}
}

// TestSETPollRoundTrip: the transmitter queues, ssf serve serves RFC 8936 poll,
// and the receiver polls, accepts and acknowledges.
func TestSETPollRoundTrip(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{{Name: "siem", Audience: testAudience, Delivery: ssf.DeliverPoll, Bearer: "env:SSF_POLL"}}, false)
	var acked []string
	var errs map[string]ssf.PollErr
	srv := httptest.NewServer((&ssf.Server{Home: w.txHome, Config: w.tx.Config, Signer: w.signer,
		Bearer: func(ssf.Stream) (string, error) { return "poll-token-1", nil },
		OnPoll: func(_ string, a []string, e map[string]ssf.PollErr) { acked, errs = append(acked, a...), e },
	}).Handler())
	defer srv.Close()
	d := w.tx.Emit(context.Background(), occurrence())[0]
	if d.Outcome != ssf.OutcomeQueued || d.Path == "" {
		t.Fatalf("emit: %+v", d)
	}
	poller := &ssf.Poller{URL: srv.URL + "/ssf/poll/siem", Bearer: "poll-token-1"}
	res, err := poller.Poll(context.Background(), w.rx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Err != nil || res[0].Accepted.Revokes != ssf.RevokesSession {
		t.Fatalf("poll: %+v", res)
	}
	if len(acked) != 1 || acked[0] != d.JTI || len(errs) != 0 {
		t.Errorf("acked %v errs %v, want %s", acked, errs, d.JTI)
	}
	if _, err := os.Stat(d.Path); !os.IsNotExist(err) {
		t.Errorf("the acknowledged SET is still queued: %v", err)
	}
	// Nothing is left to poll.
	if res, err := poller.Poll(context.Background(), w.rx); err != nil || len(res) != 0 {
		t.Errorf("second poll: %v %v", res, err)
	}
	// A wrong token is refused.
	bad := &ssf.Poller{URL: srv.URL + "/ssf/poll/siem", Bearer: "wrong"}
	if _, err := bad.Poll(context.Background(), w.rx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("a wrong token: %v", err)
	}
	// An unknown receiver is not found.
	if code, err := status(http.Post(srv.URL+"/ssf/poll/other", "application/json", strings.NewReader("{}"))); err != nil || code != http.StatusNotFound {
		t.Errorf("unknown receiver: %d %v", code, err)
	}
}

// TestSETPollReportsRefusedSets: a SET the receiver refuses is reported in
// setErrs and leaves the queue.
func TestSETPollReportsRefusedSets(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{{Name: "siem", Audience: "https://someone-else.example.com", Delivery: ssf.DeliverPoll, Bearer: "env:X"}}, false)
	var errs map[string]ssf.PollErr
	srv := httptest.NewServer((&ssf.Server{Home: w.txHome, Config: w.tx.Config, Signer: w.signer,
		Bearer: func(ssf.Stream) (string, error) { return "t", nil },
		OnPoll: func(_ string, _ []string, e map[string]ssf.PollErr) { errs = e },
	}).Handler())
	defer srv.Close()
	d := w.tx.Emit(context.Background(), occurrence())[0]
	res, err := (&ssf.Poller{URL: srv.URL + "/ssf/poll/siem", Bearer: "t"}).Poll(context.Background(), w.rx)
	if err != nil || len(res) != 1 || res[0].Err == nil {
		t.Fatalf("poll: %v %+v", err, res)
	}
	if got := errs[d.JTI]; got.Err != "invalid_audience" {
		t.Errorf("setErrs %+v", errs)
	}
}

func TestSETServerMetadataAndKeys(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{
		{Name: "siem", Audience: testAudience, Delivery: ssf.DeliverPoll, Bearer: "env:X"},
		{Name: "idp", Audience: testAudience, Delivery: ssf.DeliverPush, Target: "idp"},
	}, false)
	srv := httptest.NewServer((&ssf.Server{Home: w.txHome, Config: w.tx.Config, Signer: w.signer}).Handler())
	defer srv.Close()
	res, err := http.Get(srv.URL + "/.well-known/ssf-configuration")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var m ssf.Metadata
	if err := json.NewDecoder(res.Body).Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m.SpecVersion != "1_0" || m.Issuer != testIssuer || m.JWKSURI != "https://agents.example.com/.well-known/ssf-jwks.json" ||
		len(m.Delivery) != 2 || m.Delivery[0] != "urn:ietf:rfc:8935" || m.Delivery[1] != "urn:ietf:rfc:8936" {
		t.Errorf("metadata %+v", m)
	}
	res, err = http.Get(srv.URL + "/.well-known/ssf-jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(b), w.signer.KID) {
		t.Errorf("jwks %s", b)
	}
}

func TestWellKnownPath(t *testing.T) {
	for issuer, want := range map[string]string{
		"https://agents.example.com":          "/.well-known/ssf-configuration",
		"https://agents.example.com/":         "/.well-known/ssf-configuration",
		"https://agents.example.com/tenant/1": "/.well-known/ssf-configuration/tenant/1",
	} {
		if got := ssf.WellKnownPath(issuer); got != want {
			t.Errorf("%s: %s, want %s", issuer, got, want)
		}
	}
}

// TestSETRefusals: each way a SET is refused has its own code, and nothing is
// kept.
func TestSETRefusals(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{fileStream(t)}, false)
	good := func() string {
		d := w.tx.Emit(context.Background(), occurrence())[0]
		b, err := os.ReadFile(d.Path)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	code := func(err error) string {
		var rej *ssf.RejectError
		if !errors.As(err, &rej) {
			t.Fatalf("not a rejection: %v", err)
		}
		return rej.Code
	}
	t.Run("replay", func(t *testing.T) {
		set := good()
		if _, err := w.rx.Accept(set); err != nil {
			t.Fatal(err)
		}
		if _, err := w.rx.Accept(set); code(err) != ssf.RejectReplay {
			t.Errorf("got %v", err)
		}
	})
	t.Run("wrong issuer", func(t *testing.T) {
		tr := &ssf.Transmitter{Issuer: "https://other.example.com/"}
		res, _ := tr.Build(w.signer, ssf.Stream{Name: "x", Audience: testAudience, Delivery: ssf.DeliverFile}, occurrence(), base)
		if _, err := w.rx.Accept(res.Compact); code(err) != ssf.RejectIssuer {
			t.Errorf("got %v", err)
		}
	})
	t.Run("wrong audience", func(t *testing.T) {
		tr := &ssf.Transmitter{Issuer: testIssuer}
		res, _ := tr.Build(w.signer, ssf.Stream{Name: "x", Audience: "https://elsewhere.example.com", Delivery: ssf.DeliverFile}, occurrence(), base)
		if _, err := w.rx.Accept(res.Compact); code(err) != ssf.RejectAudience {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a key that is not the transmitter's", func(t *testing.T) {
		tr := &ssf.Transmitter{Issuer: testIssuer}
		res, _ := tr.Build(edSigner(t), ssf.Stream{Name: "x", Audience: testAudience, Delivery: ssf.DeliverFile}, occurrence(), base)
		_, err := w.rx.Accept(res.Compact)
		if code(err) != ssf.RejectSignature {
			t.Errorf("got %v", err)
		}
	})
	t.Run("a tampered SET", func(t *testing.T) {
		set := good()
		parts := strings.Split(set, ".")
		parts[1] = parts[1][:len(parts[1])-3] + "AAA"
		if _, err := w.rx.Accept(strings.Join(parts, ".")); err == nil || code(err) == "" {
			t.Errorf("got %v", err)
		}
	})
	t.Run("an alg that is not allowed", func(t *testing.T) {
		rsaSet := ssf.NewRSASigner(testRSA(t))
		tr := &ssf.Transmitter{Issuer: testIssuer}
		res, _ := tr.Build(rsaSet, ssf.Stream{Name: "x", Audience: testAudience, Delivery: ssf.DeliverFile}, occurrence(), base)
		// The receiver's keys are the Ed25519 key's: an RS256 SET is a key problem.
		if _, err := w.rx.Accept(res.Compact); code(err) != ssf.RejectSignature {
			t.Errorf("got %v", err)
		}
	})
	t.Run("stale and future", func(t *testing.T) {
		tr := &ssf.Transmitter{Issuer: testIssuer}
		st := ssf.Stream{Name: "x", Audience: testAudience, Delivery: ssf.DeliverFile}
		old, _ := tr.Build(w.signer, st, occurrence(), base.Add(-30*24*time.Hour))
		if _, err := w.rx.Accept(old.Compact); code(err) != ssf.RejectStale {
			t.Errorf("old: %v", err)
		}
		future, _ := tr.Build(w.signer, st, occurrence(), base.Add(time.Hour))
		if _, err := w.rx.Accept(future.Compact); code(err) != ssf.RejectFuture {
			t.Errorf("future: %v", err)
		}
	})
	t.Run("nothing was kept", func(t *testing.T) {
		st := ssf.ReadState(w.rxHome, w.rx.Config, base)
		if len(st.Entries) != 1 { // only the accepted replay test's SET
			t.Errorf("%d entries kept", len(st.Entries))
		}
	})
}

// TestSETSSFClaims: a SET that breaks an SSF rule is refused even when it is
// signed by a trusted key.
func TestSETSSFClaims(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{fileStream(t)}, false)
	signed := func(claims map[string]any) string {
		claims["iss"], claims["aud"], claims["jti"], claims["iat"] = testIssuer, testAudience, "j"+time.Now().String(), base.Unix()
		b, _ := json.Marshal(claims)
		c, err := w.signer.Sign(b)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	sub := map[string]any{"format": "opaque", "id": testTag}
	ev := map[string]any{ssf.EventSessionRevoked: map[string]any{}}
	for name, claims := range map[string]map[string]any{
		"exp present":        {"sub_id": sub, "events": ev, "exp": base.Unix() + 60},
		"sub present":        {"sub_id": sub, "sub": "x", "events": ev},
		"no sub_id":          {"events": ev},
		"two events":         {"sub_id": sub, "events": map[string]any{ssf.EventSessionRevoked: map[string]any{}, ssf.EventCredentialChange: map[string]any{}}},
		"a sub_id of a kind": {"sub_id": map[string]any{"format": "email", "email": "a@b.c"}, "events": ev},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := w.rx.Accept(signed(claims))
			var rej *ssf.RejectError
			if name == "a sub_id of a kind" {
				// It is a valid SET about a subject agent-tag cannot match: accepted,
				// and revokes nobody.
				if err != nil {
					t.Fatalf("got %v", err)
				}
				return
			}
			if !errors.As(err, &rej) {
				t.Fatalf("got %v, want a rejection", err)
			}
		})
	}
}

func TestSETFileDirectory(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{fileStream(t)}, false)
	dir := t.TempDir()
	d := w.tx.Emit(context.Background(), occurrence())[0]
	b, _ := os.ReadFile(d.Path)
	write(t, dir, "one.jws", string(b))
	write(t, dir, "two.jws", "not a set")
	write(t, dir, ".still-being-written", string(b))
	res, err := ssf.ScanDir(dir, w.rx)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("%d results", len(res))
	}
	for _, name := range []string{"accepted/one.jws", "rejected/two.jws", "rejected/two.jws.reason", ".still-being-written"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A second scan finds nothing new.
	if res, _ := ssf.ScanDir(dir, w.rx); len(res) != 0 {
		t.Errorf("second scan: %d results", len(res))
	}
}

func TestSETListenLoopback(t *testing.T) {
	if l, err := ssf.ListenLoopback("127.0.0.1:0"); err != nil {
		t.Errorf("loopback: %v", err)
	} else {
		l.Close()
	}
	for _, addr := range []string{"0.0.0.0:8935", "192.0.2.1:8935", "example.com:80", ":8935", "8935"} {
		if l, err := ssf.ListenLoopback(addr); err == nil {
			l.Close()
			t.Errorf("%s: listened", addr)
		}
	}
}

func TestSETClear(t *testing.T) {
	w := newWorld(t, edSigner(t), []ssf.Stream{fileStream(t)}, false)
	for range 2 {
		d := w.tx.Emit(context.Background(), occurrence())[0]
		b, _ := os.ReadFile(d.Path)
		if _, err := w.rx.Accept(string(b)); err != nil {
			t.Fatal(err)
		}
	}
	st := ssf.ReadState(w.rxHome, w.rx.Config, base)
	if len(st.Entries) != 2 {
		t.Fatalf("%d entries", len(st.Entries))
	}
	if n, err := ssf.Clear(w.rxHome, st.Entries[0].JTI); err != nil || n != 1 {
		t.Fatalf("clear one: %d %v", n, err)
	}
	if n, _ := ssf.Clear(w.rxHome, ""); n != 1 {
		t.Errorf("clear all: %d", n)
	}
}

// status returns the status code of a response and closes its body.
func status(res *http.Response, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	return res.StatusCode, nil
}
