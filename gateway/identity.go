package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// Request fields that carry the verified identity to the upstream with
// UpstreamIdentity.Header. Agent-Tag-Launch is the launch id here, not the
// launch certificate that the same field name carries in a proof (the proof
// fields are removed before the request is forwarded).
const (
	HeaderVerifiedOwner = "Agent-Tag-Verified-Owner"
	HeaderVerifiedTag   = "Agent-Tag-Verified-Tag"
	HeaderLaunch        = "Agent-Tag-Launch"
)

// maxIdentityValue bounds one identity header value.
const maxIdentityValue = 256

// UpstreamIdentity says how a gateway tells the upstream who the verified
// agent is. Both ways are opt-in and happen after the proof is verified, on
// the request that is forwarded; the signed digest covers the request the
// client sent, so it is unaffected. A request without a valid proof gets
// neither, and a client's own Agent-Tag-* fields never pass the gateway.
type UpstreamIdentity struct {
	// Header adds Agent-Tag-Verified-Owner, Agent-Tag-Verified-Tag and
	// Agent-Tag-Launch to the forwarded request (and to the 200 answer of
	// the authz endpoint, for a front proxy to copy).
	Header bool
	// Body sets the end-user field of the request body to the tag id:
	// "user" and "safety_identifier" of an OpenAI chat completions,
	// completions or responses request, and metadata.user_id of an Anthropic
	// messages request. It replaces a value the client set.
	Body bool
}

// On reports whether either way is on.
func (u UpstreamIdentity) On() bool { return u.Header || u.Body }

// String returns the value that ParseUpstreamIdentity reads: "off",
// "header", "body" or "header,body".
func (u UpstreamIdentity) String() string {
	switch {
	case u.Header && u.Body:
		return "header,body"
	case u.Header:
		return "header"
	case u.Body:
		return "body"
	}
	return "off"
}

// ParseUpstreamIdentity reads the value of --upstream-identity: "off" (or
// empty), "header", "body", or both separated by a comma.
func ParseUpstreamIdentity(s string) (UpstreamIdentity, error) {
	var u UpstreamIdentity
	for _, part := range strings.Split(s, ",") {
		switch strings.TrimSpace(part) {
		case "header":
			u.Header = true
		case "body":
			u.Body = true
		case "", "off":
		default:
			return UpstreamIdentity{}, fmt.Errorf("--upstream-identity %q: want off, header, body or header,body", s)
		}
	}
	return u, nil
}

// via is the value of LogRecord.UpstreamIdentity for what was applied.
func (u UpstreamIdentity) via(header, body bool) string {
	return UpstreamIdentity{Header: u.Header && header, Body: u.Body && body}.String()
}

// setIdentityHeaders sets the identity fields for a verified result,
// replacing any value that was there.
func setIdentityHeaders(h http.Header, res Result) {
	h.Set(HeaderVerifiedOwner, headerValue(res.Owner))
	h.Set(HeaderVerifiedTag, headerValue(res.TagID))
	if res.LaunchID != "" {
		h.Set(HeaderLaunch, headerValue(res.LaunchID))
	} else {
		h.Del(HeaderLaunch)
	}
}

// headerValue makes a claim safe for a header: printable ASCII as it is, a
// "%" and every other byte as %XX (so a name with an accent or a control
// character cannot break the field), cut at maxIdentityValue bytes.
func headerValue(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < maxIdentityValue; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e || c == '%' {
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

// identityBody returns the request body with the tag id set as the end-user
// field of the API that the path names, and true when it changed. The body
// is returned as it is when the path is not a chat, completion, responses or
// messages call, the content is not a JSON object, or it is compressed.
func identityBody(r *http.Request, body []byte, tagID string) ([]byte, bool) {
	if len(body) == 0 || tagID == "" || r.Header.Get("Content-Encoding") != "" {
		return body, false
	}
	if ct := strings.ToLower(r.Header.Get("Content-Type")); ct != "" && !strings.Contains(ct, "json") {
		return body, false
	}
	path := strings.TrimSuffix(r.URL.Path, "/")
	var anthropic bool
	switch {
	case strings.HasSuffix(path, "/messages"):
		anthropic = true
	case strings.HasSuffix(path, "/chat/completions"), strings.HasSuffix(path, "/completions"), strings.HasSuffix(path, "/responses"):
	default:
		return body, false
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(body, &obj) != nil || obj == nil {
		return body, false
	}
	id, _ := json.Marshal(tagID)
	if anthropic {
		meta := map[string]json.RawMessage{}
		if raw, ok := obj["metadata"]; ok {
			var m map[string]json.RawMessage
			if json.Unmarshal(raw, &m) == nil && m != nil {
				meta = m
			}
		}
		meta["user_id"] = id
		raw, err := marshalPlain(meta)
		if err != nil {
			return body, false
		}
		obj["metadata"] = raw
	} else {
		obj["user"] = id
		obj["safety_identifier"] = id
	}
	out, err := marshalPlain(obj)
	if err != nil || bytes.Equal(out, body) {
		return body, false
	}
	return out, true
}

// marshalPlain encodes v without escaping <, > and &, so the strings of the
// request that pass through the rewrite keep the bytes the client sent.
func marshalPlain(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}
