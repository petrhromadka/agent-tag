package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/jose"
	"github.com/petrhromadka/agent-tag/internal/tag"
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

// HeaderIdentityToken carries the identity token of a request when
// Authorization holds something else (a provider API key). The gateway
// consumes it: a forwarded request never carries it.
const HeaderIdentityToken = "Agent-Tag-Identity-Token" //nolint:gosec // the name of a request field, not a credential

// IdentityTokenOptions make a verifier require, beside the signed proof, an
// identity token that another system issued for the agent: a JWT-SVID, an
// Entra agent token. The token comes in "Authorization: Bearer <token>" (a
// JWS only; an API key there is not mistaken for it) or in
// Agent-Tag-Identity-Token. It must verify offline against Keys, and name the
// identity that the tag's spiffe_id or entra_agent_id link names: a request
// with a valid proof and an identity that does not match the tag is refused as
// claim-invalid. Authorization is not consumed: it goes upstream as the agent
// sent it, like any other credential.
type IdentityTokenOptions struct {
	// Keys returns the key set that verifies the token, on every request, so
	// that a rotated bundle file is picked up.
	Keys func() (*jose.KeySet, error)
	// Profile is the kind of token (jose.ProfileJWTSVID, ...); empty detects it.
	Profile string
	// Audience and Issuer, when set, are required in the token.
	Audience, Issuer string
	// Leeway is the clock skew the token's lifetime is checked with.
	Leeway time.Duration
}

// identityTokenOf returns the identity token of a request: the field
// Agent-Tag-Identity-Token, or else a bearer credential in Authorization that
// has the shape of a compact JWS (three dot-separated parts).
func identityTokenOf(h http.Header) (token string, err error) {
	if vals := h.Values(HeaderIdentityToken); len(vals) > 0 {
		if len(vals) > 1 {
			return "", fmt.Errorf("more than one %s field", HeaderIdentityToken)
		}
		return strings.TrimSpace(vals[0]), nil
	}
	auth := strings.TrimSpace(h.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		tok := strings.TrimSpace(auth[7:])
		if strings.Count(tok, ".") == 2 && !strings.ContainsAny(tok, " \t") {
			return tok, nil
		}
	}
	return "", nil
}

// checkIdentityToken is step 10a of Verify: it returns the failing Result, or
// nil when the request carries an identity token that verifies and names the
// identity of the tag's link; it then sets the identity members of res.
func (v *Verifier) checkIdentityToken(res *Result, t *tag.Tag, h http.Header, now time.Time) *Result {
	fail := func(reason, format string, args ...any) *Result {
		res.Verdict, res.Reason, res.Detail = VerdictClaimInvalid, reason, fmt.Sprintf(format, args...)
		return res
	}
	o := v.identity
	tok, err := identityTokenOf(h)
	if err != nil {
		return fail(ReasonMalformed, "%v", err)
	}
	if tok == "" {
		return fail(ReasonIdentityTokenMissing, "the gateway requires an identity token: a JWS in Authorization: Bearer or in %s", HeaderIdentityToken)
	}
	ks, err := o.Keys()
	if err != nil {
		return fail(ReasonVerifierUnavailable, "identity keys are not available: %v", err)
	}
	r, err := jose.VerifyToken(tok, ks, jose.Options{Profile: o.Profile, Audience: o.Audience, Issuer: o.Issuer, At: now, Leeway: o.Leeway})
	if err != nil {
		// The detail names the reason code and never repeats what the token
		// said: a request field may carry a credential, and the log must not.
		return fail(ReasonIdentityTokenInvalid, "the identity token is not accepted: %s", identityRefusal(jose.Reason(err)))
	}
	cmp := identity.Compare(t.Links, identity.Presented{
		SPIFFEID: r.Identity.SPIFFEID, AgentID: r.Identity.AgentID, ObjectID: r.Identity.ObjectID,
		Blueprint: r.Identity.Blueprint, Tenant: r.Identity.Tenant,
	})
	if cmp.State != identity.StateVerified {
		return fail(ReasonIdentityLinkMismatch, "the token verifies but does not name the identity the tag's spiffe_id or entra_agent_id link names")
	}
	res.IdentityLink, res.IdentityProfile = identity.StateVerified, r.Profile
	for _, c := range cmp.Checks {
		if c.State == identity.StateVerified && (c.Name == identity.LinkSPIFFE || c.Name == identity.LinkEntraAgent) {
			res.IdentityID = c.Want
			break
		}
	}
	return nil
}

// identityRefusal explains a jose reason code in words fixed at build time.
func identityRefusal(code string) string {
	switch code {
	case "alg-none":
		return "the token is unsigned (alg none)"
	case "alg-hmac":
		return "the token uses an HMAC algorithm, which is never accepted"
	case "alg-not-allowed":
		return "the token's algorithm is not allowed for this kind of token"
	case "crit":
		return "the token has a crit header"
	case "no-keys", "kid-not-found", "kid-required":
		return "no key of the key file matches the token (" + code + ")"
	case "key-type":
		return "the key does not fit the token's algorithm"
	case "bad-signature":
		return "the signature does not verify"
	case "expired":
		return "the token has expired"
	case "not-yet-valid":
		return "the token is not valid yet"
	case "audience":
		return "the audience is not the one required"
	case "issuer":
		return "the issuer is not the one required"
	case "typ", "claim", "profile":
		return "the token does not fit the required kind of token (" + code + ")"
	}
	return "the token is malformed"
}
