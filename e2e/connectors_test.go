package e2e

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The secrets of TestConnectorSecretsRedacted. Each is long and unusual, so
// finding it anywhere is a leak.
const (
	redactClientSecret = "client-secret-Q7mZ2vX9pL4wK8rT1nB6"
	redactAccessToken  = "eyJ0eXAiOiJKV1QifQ.access-token-H3sD5fG7jK9lP2oI4uY6"
	redactSASSig       = "sig-Zx8Cv6Bn4Mm2Qw0Er9Ty7Ui5Op3As1Df"
	redactESPassword   = "es-password-Gh5Jk7Lz9Xc2Vb4Nm6Qa8"
)

// TestConnectorSecretsRedacted runs 'reconcile --from --push' against
// servers that answer with errors quoting the credentials they were sent:
// the access token and the client secret in a Graph error (Defender source),
// the basic credentials in an Elasticsearch error (Elastic source), and, in a
// second run whose source works, the signed upload URL in a storage error
// (HTTPS CSV target). None of the secrets may appear on stdout, on stderr, in
// the output files, in the state directory or in the home, and the errors
// must still be reported (with "[redacted]" in place of each secret). The
// first run also shows that a failed source blocks the push.
func TestConnectorSecretsRedacted(t *testing.T) {
	bin := buildBinary(t)
	var hunts, uploads atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil || r.PostForm.Get("client_secret") != redactClientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token_type":"Bearer","expires_in":3599,"access_token":%q}`, redactAccessToken)
	})
	mux.HandleFunc("POST /v1.0/security/runHuntingQuery", func(w http.ResponseWriter, r *http.Request) {
		if hunts.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"error":{"code":"TooManyRequests"}}`, http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, `{"error":{"code":"InternalError","message":"failed for %s (client_secret=%s)"}}`, r.Header.Get("Authorization"), redactClientSecret)
	})
	mux.HandleFunc("POST /_query", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		fmt.Fprintf(w, `{"error":{"type":"security_exception","reason":"unable to authenticate with [%s] password [%s]"},"status":401}`, r.Header.Get("Authorization"), redactESPassword)
	})
	mux.HandleFunc("PUT /verdicts/lookup.csv", func(w http.ResponseWriter, r *http.Request) {
		uploads.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><Error><Code>AuthenticationFailed</Code><Message>Server failed to authenticate the request.</Message><AuthenticationErrorDetail>Signature did not match for %s</AuthenticationErrorDetail></Error>`, r.URL.String())
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	writeFile(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})))
	uploadURL := srv.URL + "/verdicts/lookup.csv?sv=2025-11-05&sp=cw&sr=b&sig=" + redactSASSig
	writeFile(t, filepath.Join(dir, "upload-url"), uploadURL+"\n")
	tls := map[string]string{"ca_file": "ca.pem"}
	conf := map[string]any{
		"v": 1,
		"sources": map[string]any{
			"defender": map[string]any{
				"type": "defender", "tenant_id": "tenant-1", "client_id": "app-1",
				"client_secret": "env:E2E_DEFENDER_SECRET", "graph_url": srv.URL, "login_url": srv.URL, "tls": tls,
			},
			"es": map[string]any{
				"type": "elastic", "url": srv.URL, "username": "agent-tag",
				"password": "env:E2E_ES_PASSWORD", "tls": tls,
			},
			"logs": map[string]any{"type": "osquery", "paths": []string{"osqueryd.results.log"}},
		},
		"targets": map[string]any{
			"lookup-csv": map[string]any{
				"type": "https-csv", "url": "file:upload-url",
				"headers": map[string]string{"x-ms-blob-type": "BlockBlob"}, "tls": tls,
			},
		},
	}
	confPath := filepath.Join(dir, "connectors.json")
	b, err := json.MarshalIndent(conf, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, confPath, string(b))
	writeFile(t, filepath.Join(dir, "osqueryd.results.log"), "")

	e := newEnv(t, bin)
	e.extra = []string{"E2E_DEFENDER_SECRET=" + redactClientSecret, "E2E_ES_PASSWORD=" + redactESPassword}
	out, state := filepath.Join(dir, "out"), filepath.Join(dir, "state")

	// Run 1: both API sources fail with errors that quote credentials. The
	// verdicts are written, but not pushed.
	stdout1, stderr1, code := e.do("reconcile", "--connectors", confPath, "--state", state, "--out", out,
		"--from", "defender", "--from", "es", "--push", "lookup-csv")
	t.Logf("run 1 stdout:\n%s\nstderr:\n%s", stdout1, stderr1)
	if code != 1 {
		t.Fatalf("run 1: exit %d, want 1: both sources failed", code)
	}
	if hunts.Load() < 2 || uploads.Load() != 0 {
		t.Fatalf("run 1: hunting calls %d, uploads %d: want the retried hunt and no upload", hunts.Load(), uploads.Load())
	}
	for _, want := range []string{"source defender", "source es", "HTTP 500", "HTTP 401", "[redacted]", "not pushing"} {
		if !strings.Contains(stderr1, want) {
			t.Errorf("run 1: stderr does not report %q", want)
		}
	}

	// Run 2: a source that works, and an upload refused with an error that
	// quotes the signed URL.
	stdout2, stderr2, code := e.do("reconcile", "--connectors", confPath, "--state", state, "--out", out,
		"--from", "logs", "--push", "lookup-csv")
	t.Logf("run 2 stdout:\n%s\nstderr:\n%s", stdout2, stderr2)
	if code != 1 || uploads.Load() != 1 {
		t.Fatalf("run 2: exit %d, uploads %d: want the refused upload", code, uploads.Load())
	}
	for _, want := range []string{"target lookup-csv", "HTTP 403", "[redacted]"} {
		if !strings.Contains(stderr2, want) {
			t.Errorf("run 2: stderr does not report %q", want)
		}
	}

	// What a source pulled is progress, not an error: no "fix:" line may follow it.
	lines := strings.Split(stderr2, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "agent-tag: source logs: ") && strings.Contains(l, " events from ") &&
			i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "fix:") {
			t.Errorf("run 2: the progress line %q is followed by a fix line %q", l, lines[i+1])
		}
	}

	secrets := map[string]string{
		"client secret":           redactClientSecret,
		"access token":            redactAccessToken,
		"SAS signature":           redactSASSig,
		"Elasticsearch password":  redactESPassword,
		"basic credentials (b64)": base64.StdEncoding.EncodeToString([]byte("agent-tag:" + redactESPassword)),
	}
	texts := map[string]string{"run 1 stdout": stdout1, "run 1 stderr": stderr1, "run 2 stdout": stdout2, "run 2 stderr": stderr2}
	for _, root := range []string{out, state, e.home} {
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil //nolint:nilerr // a file that cannot be read cannot hold the secret either
			}
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			texts[p] = string(data)
			return nil
		})
	}
	if _, ok := texts[filepath.Join(out, "lookup.csv")]; !ok {
		t.Errorf("no lookup.csv in %s: the verdicts were not written although the sources failed", out)
	}
	for where, text := range texts {
		for what, s := range secrets {
			if strings.Contains(text, s) {
				t.Errorf("%s contains the %s", where, what)
			}
		}
	}

	// A secret written into the configuration itself is refused, without
	// repeating it.
	conf["sources"].(map[string]any)["defender"].(map[string]any)["client_secret"] = redactClientSecret
	b, _ = json.Marshal(conf)
	writeFile(t, confPath, string(b))
	_, stderr, code := e.do("reconcile", "--connectors", confPath, "--state", state, "--from", "defender")
	if code != 1 || !strings.Contains(stderr, `"env:NAME" or "file:PATH"`) || strings.Contains(stderr, redactClientSecret) {
		t.Fatalf("literal secret: exit %d, stderr %q", code, stderr)
	}
}
