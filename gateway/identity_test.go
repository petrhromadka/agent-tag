package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseUpstreamIdentity(t *testing.T) {
	for in, want := range map[string]UpstreamIdentity{
		"": {}, "off": {}, "header": {Header: true}, "body": {Body: true}, "header,body": {Header: true, Body: true}, "body, header": {Header: true, Body: true},
	} {
		got, err := ParseUpstreamIdentity(in)
		if err != nil || got != want {
			t.Errorf("%q: %+v %v, want %+v", in, got, err, want)
		}
		if got.String() == "" || (got != UpstreamIdentity{}) != got.On() {
			t.Errorf("%q: string %q on %v", in, got.String(), got.On())
		}
	}
	if _, err := ParseUpstreamIdentity("cookie"); err == nil || !strings.Contains(err.Error(), "want off, header, body or header,body") {
		t.Errorf("%v", err)
	}
	if got, _ := ParseUpstreamIdentity("header,body"); got.String() != "header,body" || got.via(true, false) != "header" || got.via(false, false) != "off" {
		t.Errorf("%q %q", got.String(), got.via(true, false))
	}
}

func TestIdentityHeaders(t *testing.T) {
	h := http.Header{}
	h.Set(HeaderVerifiedOwner, "forged")
	setIdentityHeaders(h, Result{Owner: "Petr Hromádka 100%", TagID: "agt2_abc", LaunchID: "0123"})
	if got := h.Get(HeaderVerifiedOwner); got != "Petr Hrom%C3%A1dka 100%25" {
		t.Errorf("owner %q", got)
	}
	if h.Get(HeaderVerifiedTag) != "agt2_abc" || h.Get(HeaderLaunch) != "0123" {
		t.Errorf("%v", h)
	}
	setIdentityHeaders(h, Result{Owner: "x\r\nEvil: 1", TagID: "t"})
	if got := h.Get(HeaderVerifiedOwner); strings.ContainsAny(got, "\r\n") || got != "x%0D%0AEvil: 1" || h.Get(HeaderLaunch) != "" {
		t.Errorf("%q launch %q", got, h.Get(HeaderLaunch))
	}
	if got := headerValue(strings.Repeat("a", 1000)); len(got) != maxIdentityValue {
		t.Errorf("%d bytes", len(got))
	}
}

func idReq(path, ct string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, nil)
	if ct != "" {
		r.Header.Set("Content-Type", ct)
	}
	return r
}

func bodyMap(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return m
}

func TestIdentityBodyOpenAI(t *testing.T) {
	in := []byte(`{"model":"gpt-5.2","user":"someone-else","messages":[{"role":"user","content":"a <b> & c"}]}`)
	for _, path := range []string{"/openai/v1/chat/completions", "/openai/v1/responses", "/v1/completions", "/openai/v1/chat/completions/"} {
		out, changed := identityBody(idReq(path, "application/json"), in, "agt2_abc")
		m := bodyMap(t, out)
		if !changed || m["user"] != "agt2_abc" || m["safety_identifier"] != "agt2_abc" || m["model"] != "gpt-5.2" {
			t.Errorf("%s: %v", path, m)
		}
		if !strings.Contains(string(out), "a <b> & c") {
			t.Errorf("%s: the rest of the body was rewritten: %s", path, out)
		}
	}
}

func TestIdentityBodyAnthropic(t *testing.T) {
	in := []byte(`{"model":"claude-sonnet-5-5","max_tokens":9,"metadata":{"user_id":"user_x","other":1},"messages":[]}`)
	out, changed := identityBody(idReq("/anthropic/v1/messages", "application/json; charset=utf-8"), in, "agt2_abc")
	meta := bodyMap(t, out)["metadata"].(map[string]any)
	if !changed || meta["user_id"] != "agt2_abc" || meta["other"] != float64(1) {
		t.Errorf("%v", meta)
	}
	out, changed = identityBody(idReq("/anthropic/v1/messages", "application/json"), []byte(`{"model":"m","metadata":null}`), "agt2_abc")
	if meta := bodyMap(t, out)["metadata"].(map[string]any); !changed || meta["user_id"] != "agt2_abc" {
		t.Errorf("null metadata: %v", meta)
	}
	out, changed = identityBody(idReq("/anthropic/v1/messages", ""), []byte(`{"model":"m"}`), "agt2_abc")
	if meta := bodyMap(t, out)["metadata"].(map[string]any); !changed || meta["user_id"] != "agt2_abc" {
		t.Errorf("no metadata: %v", meta)
	}
}

func TestIdentityBodyLeavesOtherRequestsAlone(t *testing.T) {
	for _, c := range []struct {
		name, path, ct, enc, body string
	}{
		{"other path", "/anthropic/v1/messages/count_tokens", "application/json", "", `{"model":"m"}`},
		{"models list", "/openai/v1/models", "application/json", "", `{"a":1}`},
		{"not json", "/openai/v1/chat/completions", "text/plain", "", `{"a":1}`},
		{"compressed", "/openai/v1/chat/completions", "application/json", "gzip", "\x1f\x8b"},
		{"not an object", "/openai/v1/chat/completions", "application/json", "", `[1,2]`},
		{"invalid", "/openai/v1/chat/completions", "application/json", "", `{"a":`},
		{"empty", "/openai/v1/chat/completions", "application/json", "", ``},
	} {
		r := idReq(c.path, c.ct)
		if c.enc != "" {
			r.Header.Set("Content-Encoding", c.enc)
		}
		out, changed := identityBody(r, []byte(c.body), "agt2_abc")
		if changed || string(out) != c.body {
			t.Errorf("%s: changed=%v %q", c.name, changed, out)
		}
	}
	if _, changed := identityBody(idReq("/openai/v1/chat/completions", "application/json"), []byte(`{"model":"m"}`), ""); changed {
		t.Error("no tag id, nothing to set")
	}
}
