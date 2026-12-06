package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The session field is the one request field the gateway copies into its log
// (CodeQL go/clear-text-logging, docs/openssf-best-practices.md): these tests
// pin that what it copies is an identifier fit for a log line and that a field
// that carries a credential cannot be named.

func TestEncodeSessionID(t *testing.T) {
	long := strings.Repeat("a", maxSessionID+50)
	for _, tt := range []struct{ in, want string }{
		{"0b6e1f6a-7c1d-4a3e-9f64-2d1a6c0c3b11", "0b6e1f6a-7c1d-4a3e-9f64-2d1a6c0c3b11"}, // a UUID is unchanged
		{"01HZX9K3M4N5P6Q7R8S9T0V1W2", "01HZX9K3M4N5P6Q7R8S9T0V1W2"},
		{"a b", "a%20b"},
		{"a\r\nb", "a%0D%0Ab"},
		{"a\x00b", "a%00b"},
		{"50%", "50%25"},
		{"café", "caf%C3%A9"},
		{"a\x7fb", "a%7Fb"},
		{long, long[:maxSessionID]},
		{strings.Repeat("\n", maxSessionID), strings.Repeat("%0A", maxSessionID/3)},
	} {
		got := encodeSessionID(tt.in)
		if got != tt.want {
			t.Errorf("encodeSessionID(%q) = %q, want %q", tt.in, got, tt.want)
		}
		if len(got) > maxSessionID {
			t.Errorf("encodeSessionID(%q): %d bytes, more than %d", tt.in, len(got), maxSessionID)
		}
	}
}

func TestSessionHeadersRefuseCredentials(t *testing.T) {
	for _, bad := range []string{
		"Authorization", "proxy-authorization", "Cookie", "Set-Cookie", "X-Api-Key", "x-goog-api-key", "anthropic_api_key",
		"X-Session-Token", "x-secret", "Agent-Tag-Token", "X-Agent-Tag", "Signature", "Signature-Input", "Content-Digest",
		"", "has space", "x:y", "té",
	} {
		if err := checkSessionHeaders([]string{"session-id", bad}); err == nil {
			t.Errorf("session field %q was accepted", bad)
		}
	}
	for _, good := range [][]string{DefaultSessionHeaders, {"X-Request-Id"}, {"x-conversation-id", "Mcp-Session-Id"}} {
		if err := checkSessionHeaders(good); err != nil {
			t.Errorf("session fields %v: %v", good, err)
		}
	}
}

func TestGatewayRefusesCredentialSessionField(t *testing.T) {
	trust := new(SwapTrust)
	trust.Store(&Trust{})
	v := NewVerifier(trust.Load, VerifierOptions{})
	if _, err := NewAuthz(AuthzConfig{Verifier: v, SessionHeaders: []string{"Authorization"}}); err == nil || !strings.Contains(err.Error(), "Authorization") {
		t.Errorf("NewAuthz with Authorization as session field: %v", err)
	}
	r, err := ParseRoute("/x/=http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewProxy(ProxyConfig{Verifier: v, Routes: []Route{r}, SessionHeaders: []string{"cookie"}}); err == nil {
		t.Error("NewProxy with cookie as session field was accepted")
	}
}

func TestSessionIDInLog(t *testing.T) {
	p, _, logs := proxyForTest(t, ModeObserve, func(c *ProxyConfig) { c.SessionHeaders = []string{"X-Conversation-Id"} })
	req := httptest.NewRequest(http.MethodPost, "/anthropic/v1/messages", strings.NewReader("{}"))
	req.Header.Set("X-Conversation-Id", " conv-1\r\n{\"forged\":true} ")
	req.Header.Set("Authorization", "Bearer sk-must-not-be-logged")
	req.Header.Set("Session-Id", "other") // not named: not read
	p.ServeHTTP(httptest.NewRecorder(), req)

	line := bytes.TrimSpace(logs.Bytes())
	if bytes.ContainsAny(line, "\r\n") {
		t.Fatalf("the log record spans lines: %q", line)
	}
	var rec LogRecord
	if err := json.Unmarshal(line, &rec); err != nil {
		t.Fatalf("log line %q: %v", line, err)
	}
	// A quote is printable ASCII and stays (JSON escapes it); the line break is escaped.
	if want := "conv-1%0D%0A{\"forged\":true}"; rec.SessionID != want {
		t.Errorf("session_id %q, want %q", rec.SessionID, want)
	}
	if strings.Contains(string(line), "sk-must-not-be-logged") {
		t.Errorf("the log holds the Authorization value: %s", line)
	}
}
