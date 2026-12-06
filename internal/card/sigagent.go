package card

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

// A Signature Agent Card (draft-meunier-webbotauth-registry-04) is JSON that a signature agent
// publishes at its client_id URL: OAuth client metadata plus one web_bot_auth object. It is also
// an OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-03), the
// form MCP 2026-07-28 prefers for client identity, so the same file serves both readers.

// SigAgent is what a Signature Agent Card says. Empty members are left out.
type SigAgent struct {
	ClientID     string
	ClientName   string
	ClientURI    string
	LogoURI      string
	Contacts     []string
	RedirectURIs []string
	JWKSURI      string
	WebBotAuth   WebBotAuth
}

// WebBotAuth is the web_bot_auth object (registry draft, section 3.2). Every member is a claim by
// the signature agent, not something a verifier can check.
type WebBotAuth struct {
	ExpectedUserAgent string
	RFC9309Token      string
	RFC9309Compliance *bool
	Trigger           string
	Purpose           string
	TargetedContent   string
	RateControl       string
	RateExpectation   string
	KnownURLs         []string
	IPsURI            string
}

// Build renders the card as indented JSON and a newline, members in the order of the draft's
// example. It refuses a card the draft or the CIMD draft would refuse.
func (s SigAgent) Build() ([]byte, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("{\n")
	members := []struct {
		key string
		val any
		set bool
	}{
		{"client_id", s.ClientID, true},
		{"client_name", s.ClientName, s.ClientName != ""},
		{"client_uri", s.ClientURI, s.ClientURI != ""},
		{"logo_uri", s.LogoURI, s.LogoURI != ""},
		{"contacts", s.Contacts, len(s.Contacts) > 0},
		{"redirect_uris", s.RedirectURIs, len(s.RedirectURIs) > 0},
		{"jwks_uri", s.JWKSURI, s.JWKSURI != ""},
		// The card holds no secret, and the keys behind jwks_uri are public: the one client
		// authentication a CIMD can declare that fits is a signature by the key in that set.
		{"token_endpoint_auth_method", "private_key_jwt", s.JWKSURI != ""},
		{"web_bot_auth", s.WebBotAuth.object(), len(s.WebBotAuth.members()) > 0},
	}
	first := true
	for _, m := range members {
		if !m.set {
			continue
		}
		if !first {
			b.WriteString(",\n")
		}
		first = false
		val, err := inlineJSON(m.val)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(&b, "  %q: %s", m.key, val)
	}
	b.WriteString("\n}\n")
	return b.Bytes(), nil
}

// inlineJSON renders a value on one line; an array of strings gets a space after each comma, as
// in the drafts' examples.
func inlineJSON(v any) ([]byte, error) {
	switch x := v.(type) {
	case json.RawMessage:
		return x, nil
	case []string:
		parts := make([]string, len(x))
		for i, e := range x {
			b, err := marshalNoEscape(e, "", "")
			if err != nil {
				return nil, err
			}
			parts[i] = string(b)
		}
		return []byte("[" + strings.Join(parts, ", ") + "]"), nil
	}
	return marshalNoEscape(v, "", "")
}

// webBotMember is one member of the web_bot_auth object in draft order.
type webBotMember struct {
	key string
	val any
}

func (w WebBotAuth) members() []webBotMember {
	var m []webBotMember
	add := func(k string, v any, set bool) {
		if set {
			m = append(m, webBotMember{k, v})
		}
	}
	add("expected-user-agent", w.ExpectedUserAgent, w.ExpectedUserAgent != "")
	add("rfc9309-product-token", w.RFC9309Token, w.RFC9309Token != "")
	if w.RFC9309Compliance != nil {
		add("rfc9309-compliance", *w.RFC9309Compliance, true)
	}
	add("trigger", w.Trigger, w.Trigger != "")
	add("purpose", w.Purpose, w.Purpose != "")
	add("targeted-content", w.TargetedContent, w.TargetedContent != "")
	add("rate-control", w.RateControl, w.RateControl != "")
	add("rate-expectation", w.RateExpectation, w.RateExpectation != "")
	add("known-urls", w.KnownURLs, len(w.KnownURLs) > 0)
	add("ips_uri", w.IPsURI, w.IPsURI != "")
	return m
}

// object renders the web_bot_auth members in draft order.
func (w WebBotAuth) object() json.RawMessage {
	var b bytes.Buffer
	b.WriteString("{\n")
	for i, m := range w.members() {
		if i > 0 {
			b.WriteString(",\n")
		}
		val, _ := inlineJSON(m.val)
		fmt.Fprintf(&b, "    %q: %s", m.key, val)
	}
	b.WriteString("\n  }")
	return b.Bytes()
}

// Validate checks the card against the members and rules of the two drafts.
func (s SigAgent) Validate() error {
	var p []string
	// All strings are UTF-8 (draft section 3); encoding/json would replace a byte that is not with
	// U+FFFD and write a card that says something else than it was given.
	all := append([]string{s.ClientID, s.ClientName, s.ClientURI, s.LogoURI, s.JWKSURI}, s.Contacts...)
	all = append(all, s.RedirectURIs...)
	all = append(all, s.WebBotAuth.ExpectedUserAgent, s.WebBotAuth.RFC9309Token, s.WebBotAuth.Trigger, s.WebBotAuth.Purpose,
		s.WebBotAuth.TargetedContent, s.WebBotAuth.RateControl, s.WebBotAuth.RateExpectation, s.WebBotAuth.IPsURI)
	all = append(all, s.WebBotAuth.KnownURLs...)
	for _, v := range all {
		if !utf8.ValidString(v) {
			return fmt.Errorf("%q is not valid UTF-8", v)
		}
	}
	if err := CheckClientID(s.ClientID); err != nil {
		p = append(p, "client_id: "+err.Error())
	}
	for _, u := range []struct{ name, val string }{{"client_uri", s.ClientURI}, {"logo_uri", s.LogoURI}, {"jwks_uri", s.JWKSURI}, {"ips_uri", s.WebBotAuth.IPsURI}} {
		if u.val == "" {
			continue
		}
		if err := checkHTTPS(u.val); err != nil {
			p = append(p, u.name+": "+err.Error())
		}
	}
	for _, c := range s.Contacts {
		if i := strings.IndexByte(c, ':'); i < 1 || i == len(c)-1 {
			p = append(p, fmt.Sprintf("contacts: %q is not a URI such as mailto:bot-support@example.com", c))
		}
	}
	for _, r := range s.RedirectURIs {
		if u, err := url.Parse(r); err != nil || u.Scheme == "" || u.Fragment != "" {
			p = append(p, fmt.Sprintf("redirect_uris: %q is not an absolute URI without a fragment", r))
		}
	}
	if t := s.WebBotAuth.Trigger; t != "" && t != "fetcher" && t != "crawler" {
		p = append(p, fmt.Sprintf("web_bot_auth.trigger: %q is neither fetcher nor crawler", t))
	}
	if len(s.WebBotAuth.members()) == 0 {
		// Without a member Build would leave web_bot_auth out, and a card without it is only an
		// OAuth client document (registry draft, section 3.2): CheckSigAgent refuses it.
		p = append(p, "web_bot_auth: at least one member is required, for example purpose")
	}
	if len(p) > 0 {
		return errors.New(strings.Join(p, "; "))
	}
	return nil
}

// CheckClientID checks a client_id the way the CIMD draft (section 3) requires of a client
// identifier URL: https, no userinfo, a path other than "/", no dot segments, no fragment. A
// query is allowed but discouraged.
func CheckClientID(id string) error {
	if id == "" {
		return errors.New("is required: the HTTPS URL the card is served from")
	}
	if err := checkHTTPS(id); err != nil {
		return err
	}
	u, _ := url.Parse(id)
	if u.Path == "" || u.Path == "/" {
		return errors.New("needs a path other than /, for example https://agents.example.com/bot")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return errors.New("must not contain . or .. path segments")
		}
	}
	return nil
}

func checkHTTPS(v string) error {
	u, err := url.Parse(v)
	switch {
	case err != nil || u.Host == "":
		return fmt.Errorf("%q is not an absolute URL", v)
	case u.Scheme != "https":
		return fmt.Errorf("%q must use https", v)
	case u.User != nil:
		return fmt.Errorf("%q must not contain a user name or password", v)
	case u.Fragment != "" || strings.Contains(v, "#"):
		return fmt.Errorf("%q must not contain a fragment", v)
	}
	return nil
}

// Problem is one finding of CheckSigAgent.
type Problem struct {
	Name   string
	Detail string
}

// webBotKnown are the members of web_bot_auth the registry draft defines. Others are ignored by a
// reader, as the draft says, and reported here as a note.
var webBotKnown = map[string]string{
	"expected-user-agent": "string", "rfc9309-product-token": "string", "rfc9309-compliance": "bool",
	"trigger": "string", "purpose": "string", "targeted-content": "string", "rate-control": "string",
	"rate-expectation": "string", "known-urls": "[]string", "ips_uri": "string",
}

// CheckSigAgent validates a Signature Agent Card document against the draft's members and the
// CIMD rules. wantID, when not empty, is the URL the card is fetched from, which must equal the
// client_id. It returns the problems found (empty when the card is valid) and notes about members
// that are ignored.
func CheckSigAgent(data []byte, wantID string) (problems, notes []string) {
	var doc map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil || doc == nil {
		return []string{"not a JSON object"}, nil
	}
	if err := checkNoDuplicates(data); err != nil {
		return []string{err.Error()}, nil
	}
	str := func(name string, required bool) string {
		raw, ok := doc[name]
		if !ok {
			if required {
				problems = append(problems, name+" is required")
			}
			return ""
		}
		var s string
		if json.Unmarshal(raw, &s) != nil || s == "" {
			problems = append(problems, name+" is not a non-empty string")
			return ""
		}
		return s
	}
	strs := func(name string) []string {
		raw, ok := doc[name]
		if !ok {
			return nil
		}
		var l []string
		if json.Unmarshal(raw, &l) != nil || len(l) == 0 {
			problems = append(problems, name+" is not a non-empty array of strings")
		}
		return l
	}
	id := str("client_id", true)
	if id != "" {
		if err := CheckClientID(id); err != nil {
			problems = append(problems, "client_id "+err.Error())
		}
		if wantID != "" && id != wantID {
			problems = append(problems, fmt.Sprintf("client_id %q is not the URL the card is served from, %q (a simple string comparison, as the drafts require)", id, wantID))
		}
	}
	str("client_name", false)
	for _, n := range []string{"client_uri", "logo_uri"} {
		if v := str(n, false); v != "" {
			if err := checkHTTPS(v); err != nil {
				problems = append(problems, n+" "+err.Error())
			}
		}
	}
	for _, c := range strs("contacts") {
		if i := strings.IndexByte(c, ':'); i < 1 || i == len(c)-1 {
			problems = append(problems, fmt.Sprintf("contacts: %q is not a URI", c))
		}
	}
	strs("redirect_uris")
	_, hasURI := doc["jwks_uri"]
	_, hasJWKS := doc["jwks"]
	switch {
	case hasURI && hasJWKS:
		problems = append(problems, "jwks_uri and jwks are both present; the draft allows only one")
	case !hasURI && !hasJWKS:
		notes = append(notes, "no jwks_uri or jwks: the card names no key")
	}
	if hasURI {
		if v := str("jwks_uri", false); v != "" {
			if err := checkHTTPS(v); err != nil {
				problems = append(problems, "jwks_uri "+err.Error())
			}
		}
	}
	if raw, ok := doc["jwks"]; ok && bytes.Contains(raw, []byte(`"d"`)) {
		problems = append(problems, "jwks contains a member named d: private key material must not be in a card")
	}
	for _, secret := range []string{"client_secret", "client_secret_expires_at"} {
		if _, ok := doc[secret]; ok {
			problems = append(problems, secret+" must not be in a Client ID Metadata Document")
		}
	}
	switch v := str("token_endpoint_auth_method", false); v {
	case "client_secret_post", "client_secret_basic", "client_secret_jwt":
		problems = append(problems, "token_endpoint_auth_method "+v+" is a shared-secret method, which a Client ID Metadata Document must not name")
	}
	raw, ok := doc["web_bot_auth"]
	if !ok {
		problems = append(problems, "web_bot_auth is required: a card without it is only an OAuth client document")
		return problems, notes
	}
	var wba map[string]json.RawMessage
	if json.Unmarshal(raw, &wba) != nil || wba == nil {
		return append(problems, "web_bot_auth is not an object"), notes
	}
	names := make([]string, 0, len(wba))
	for k := range wba {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		typ, known := webBotKnown[k]
		if !known {
			notes = append(notes, "web_bot_auth."+k+" is not a member the draft defines; readers ignore it")
			continue
		}
		var ok bool
		switch typ {
		case "string":
			var s string
			ok = json.Unmarshal(wba[k], &s) == nil && s != ""
		case "bool":
			var b bool
			ok = json.Unmarshal(wba[k], &b) == nil
		case "[]string":
			var l []string
			ok = json.Unmarshal(wba[k], &l) == nil && len(l) > 0
		}
		if !ok {
			problems = append(problems, fmt.Sprintf("web_bot_auth.%s is not a %s", k, strings.ReplaceAll(typ, "[]string", "non-empty array of strings")))
			continue
		}
		switch k {
		case "trigger":
			var s string
			_ = json.Unmarshal(wba[k], &s)
			if s != "fetcher" && s != "crawler" {
				problems = append(problems, fmt.Sprintf("web_bot_auth.trigger %q is neither fetcher nor crawler", s))
			}
		case "ips_uri":
			var s string
			_ = json.Unmarshal(wba[k], &s)
			if err := checkHTTPS(s); err != nil {
				problems = append(problems, "web_bot_auth.ips_uri "+err.Error())
			}
		}
	}
	if len(wba) == 0 {
		problems = append(problems, "web_bot_auth has no member")
	}
	return problems, notes
}
