// Package passport renders an agent-tag tag, and the facts of one launch, as
// the claim set of an Agent Passport (draft-le-agent-passport-03, an
// individual Internet-Draft, December 2026) and checks a passport back
// against what this machine knows. Everything here is offline: the draft's
// network steps (issuer metadata, the controller document, the status list)
// are reported as skipped unless the caller supplies the document.
//
// agent-tag does not issue passports in production and no relying party
// consumes them yet; the mapping is written from the draft's text, not from
// an implementation. Spec section 15 has the mapping and test vectors.
package passport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/identity"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

// Type is the "typ" of a passport's JWS header.
const Type = "agent-passport+jwt"

// MaxLifetime is the longest lifetime the draft allows (exp minus iat).
const MaxLifetime = 24 * time.Hour

// Skew is the clock skew a validator allows.
const Skew = 60 * time.Second

// DigestSHA256 is the name of the SHA-256 digest in a Digest Object, from
// the IANA Named Information Hash Algorithm Registry.
const DigestSHA256 = "sha-256"

// AliasTagPrefix and AliasEntraPrefix start the aliases agent-tag writes for
// the tag id and the Entra Agent ID. The draft does not define alias
// syntax; a SPIFFE ID is written as it is.
const (
	AliasTagPrefix     = "agent-tag:"
	AliasEntraPrefix   = "entra-agent-id:"
	AliasReceiptPrefix = "agent-tag-receipt:"
)

var b64 = base64.RawURLEncoding

// Digest is the draft's Digest Object: the hash algorithm and the digest,
// base64url without padding.
type Digest struct {
	Alg string `json:"alg"`
	Val string `json:"val"`
}

// SHA256Digest returns the SHA-256 Digest Object of data.
func SHA256Digest(data []byte) Digest {
	sum := sha256.Sum256(data)
	return Digest{Alg: DigestSHA256, Val: b64.EncodeToString(sum[:])}
}

// DigestFromHex returns the SHA-256 Digest Object of a digest given as 64
// hex characters, the form agent-tag records executable hashes in.
func DigestFromHex(h string) (Digest, error) {
	raw, err := hexDecode(h)
	if err != nil || len(raw) != sha256.Size {
		return Digest{}, fmt.Errorf("%q is not a SHA-256 digest in hex", h)
	}
	return Digest{Alg: DigestSHA256, Val: b64.EncodeToString(raw)}, nil
}

func hexDecode(s string) ([]byte, error) {
	if len(s)%2 != 0 {
		return nil, errors.New("odd length")
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		hi, lo := unhex(s[2*i]), unhex(s[2*i+1])
		if hi < 0 || lo < 0 {
			return nil, errors.New("not hex")
		}
		out[i] = byte(hi<<4 | lo) //nolint:gosec // hi and lo are 0 to 15 here
	}
	return out, nil
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// check reports whether d is a well-formed Digest Object.
func (d Digest) check() error {
	if d.Alg == "" || d.Val == "" {
		return errors.New("a digest needs alg and val")
	}
	raw, err := b64.DecodeString(d.Val)
	if err != nil {
		return errors.New("digest val is not base64url")
	}
	if d.Alg == DigestSHA256 && len(raw) != sha256.Size {
		return errors.New("sha-256 digest is not 32 bytes")
	}
	return nil
}

// JWK is the holder key as the draft's cnf.jwk carries it: the three members
// of an Ed25519 public key, in the order of RFC 8037.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

// HolderJWK returns the JWK of an Ed25519 public key.
func HolderJWK(pub ed25519.PublicKey) JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(pub)}
}

// Thumbprint returns the JWK SHA-256 thumbprint (RFC 7638, with the OKP
// members of RFC 8037) of an Ed25519 public key, base64url. It is the
// `keyid` of a request signed with the key.
func Thumbprint(pub ed25519.PublicKey) string { return JWKThumbprint(HolderJWK(pub)) }

// JWKThumbprint computes the RFC 7638 thumbprint of an OKP JWK.
func JWKThumbprint(k JWK) string {
	// The required members, in lexicographic order, with no white space. The
	// JSON comes from the encoder, never from joining strings: a member value
	// is read from a passport the verifier does not trust, and a quote or a
	// backslash in it must be escaped, not close the string (go/unsafe-quoting).
	// encoding/json writes struct fields in declaration order and nothing else
	// between them, and cannot fail on three strings.
	in, _ := json.Marshal(struct {
		Crv string `json:"crv"`
		Kty string `json:"kty"`
		X   string `json:"x"`
	}{k.Crv, k.Kty, k.X})
	sum := sha256.Sum256(in)
	return b64.EncodeToString(sum[:])
}

// ThumbprintURI is the JWK Thumbprint URI of RFC 9278, a passport's `sub`.
func ThumbprintURI(thumbprint string) string {
	return "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + thumbprint
}

// Cnf is the confirmation claim (RFC 7800).
type Cnf struct {
	JWK JWK `json:"jwk"`
}

// Tool is one entry of agent_build.tools.
type Tool struct {
	ID          string  `json:"id"`
	Attestation *Digest `json:"attestation,omitempty"`
}

// ToolBOM is the id of the agent_build tool whose attestation is the digest of
// the agent's bill of materials ('agent-tag bom'). The draft's validators
// reject a member of agent_build they do not know, so the digest goes where
// the draft already has a place for a digest of a part of the build: a tool
// with an attestation. The build digest covers it like every other tool.
const ToolBOM = "agent-tag:bom"

// Build is the agent_build claim.
type Build struct {
	Model  string  `json:"model"`
	Config Digest  `json:"config"`
	Tools  []Tool  `json:"tools,omitempty"`
	Code   *Digest `json:"code,omitempty"`
}

// BOMDigest returns the digest of the agent BOM that the build lists, or nil.
func (b Build) BOMDigest() *Digest {
	for _, t := range b.Tools {
		if t.ID == ToolBOM {
			return t.Attestation
		}
	}
	return nil
}

// Digest returns the build digest: the SHA-256 digest over the JCS form of
// the agent_build claim (draft section 4.3), which a relying party that pins
// a build compares.
func (b Build) Digest() (Digest, error) {
	raw, err := json.Marshal(b)
	if err != nil {
		return Digest{}, err
	}
	c, err := Canonicalize(raw)
	if err != nil {
		return Digest{}, err
	}
	return SHA256Digest(c), nil
}

// Ext is agent-tag's own claim, `agent_tag`. It carries what the tag and the
// launch say that the draft's claims have no place for, so a passport can be
// joined back to the tag, the launch log and EDR telemetry. A relying party
// that does not know the claim ignores it, as JWT requires.
type Ext struct {
	TagID    string `json:"tag_id"`
	KID      string `json:"kid"`
	Owner    string `json:"owner"`
	Agent    string `json:"agent"`
	Kind     string `json:"kind,omitempty"`
	LaunchID string `json:"launch_id,omitempty"`
	Host     string `json:"host,omitempty"`
	Launch   string `json:"launch,omitempty"`
	// Receipt, Chain, ChainDepth and SubAgent are set for a passport of a
	// sub-agent that runs under delegation receipts: the id of the last
	// receipt, the chain hash, the number of receipts and the sub-agent's name.
	Receipt    string `json:"receipt,omitempty"`
	Chain      string `json:"chain,omitempty"`
	ChainDepth int    `json:"chain_depth,omitempty"`
	SubAgent   string `json:"sub_agent,omitempty"`
	// IdentityLink says what the launch the passport records found out about
	// the tag's SPIFFE ID or Entra agent id link: "verified" (an identity token
	// verified offline says what the link says) or "mismatch" (it says another
	// id). It is the launcher's own record. Without it the link, which the
	// passport lists among agent_aliases, is only claimed: the owner wrote it
	// and nothing checked it. IdentityLinkID is the identity the token proved.
	IdentityLink   string `json:"identity_link,omitempty"`
	IdentityLinkID string `json:"identity_link_id,omitempty"`
}

// Claims is the claim set of an Agent Passport.
type Claims struct {
	Iss             string          `json:"iss"`
	Sub             string          `json:"sub"`
	Cnf             Cnf             `json:"cnf"`
	AgentController string          `json:"agent_controller"`
	AgentBuild      Build           `json:"agent_build"`
	AgentAliases    []string        `json:"agent_aliases,omitempty"`
	Iat             int64           `json:"iat"`
	Exp             int64           `json:"exp"`
	JTI             string          `json:"jti"`
	Status          json.RawMessage `json:"status,omitempty"`
	AgentTag        *Ext            `json:"agent_tag,omitempty"`
}

// Facts are the facts of one launch that a passport records.
type Facts struct {
	LaunchID  string
	Host      string
	Launch    string // run, wrap or attach:<kind>
	ExeSHA256 string // hex SHA-256 of the launched executable
	// Link and LinkID are the launch log's record of checking the tag's
	// identity link against an identity token: "verified", "mismatch" or
	// "claimed", and the identity the token proved.
	Link   string
	LinkID string
}

// Options are the inputs of Build beyond the tag.
type Options struct {
	Issuer     string // HTTPS URL of the issuer
	Controller string // HTTPS origin of the accountable controller
	Model      string // vendor/model-id
	Holder     ed25519.PublicKey
	// Config is the agent's configuration object as JSON. Without it the
	// configuration is the one the tag defines (ConfigObject).
	Config json.RawMessage
	Tools  []Tool
	// BOM is the digest of the agent's bill of materials ('agent-tag bom'),
	// listed in agent_build as the tool ToolBOM.
	BOM   *Digest
	TTL   time.Duration
	Now   time.Time
	Facts *Facts
	JTI   string // fixed only by tests; random otherwise
	// Chain, when set, makes the passport that of the sub-agent the chain's
	// last receipt is for: the lifetime is cut at the chain's end, the
	// configuration is the chain's own (ChainConfigObject) and the passport
	// names the receipt in an alias and in agent_tag.
	Chain *tag.Chain
}

// ConfigObject is the configuration object of a tag: the members of its
// payload that say what the agent is and what it may do, and none that vary
// with each issue (id, iat, exp, links), so that reissuing a tag with the
// same policy gives the same digest. Members that are empty are left out.
func ConfigObject(t *tag.Tag) map[string]any {
	m := map[string]any{"agent": t.Agent, "owner": t.Owner}
	set := func(k, v string) {
		if v != "" {
			m[k] = v
		}
	}
	set("kind", t.Kind)
	set("purpose", t.Purpose)
	list := func(k string, v []string) {
		if len(v) > 0 {
			items := make([]any, len(v))
			for i, s := range v {
				items[i] = s
			}
			m[k] = items
		}
	}
	list("hosts", t.Hosts)
	list("users", t.Users)
	list("exe", t.Exe)
	list("launch", t.Launch)
	list("modes", t.Modes)
	set("listen", t.Listen)
	set("config", t.Config)
	return m
}

// ChainConfigObject is the configuration object of the end of a delegation
// chain: the tag's, with the sub-agent's name and what the receipts narrowed
// it to (purposes, routes, hosts) in place of the tag's, and the depth. The
// owner, the kind and the bindings stay the tag's, which still hold.
func ChainConfigObject(c *tag.Chain) map[string]any {
	m := ConfigObject(c.Root)
	leaf := c.Leaf()
	if leaf == nil {
		return m
	}
	delete(m, "purpose")
	delete(m, "hosts")
	m["agent"] = leaf.Agent
	list := func(k string, v []string) {
		if len(v) > 0 {
			items := make([]any, len(v))
			for i, s := range v {
				items[i] = s
			}
			m[k] = items
		}
	}
	list("purposes", leaf.Purposes)
	list("routes", leaf.Routes)
	list("hosts", leaf.Hosts)
	m["delegation"] = map[string]any{"depth": leaf.Depth, "max_depth": leaf.MaxDepth}
	return m
}

// ChainConfigDigest returns the Digest Object over the JCS form of a chain's
// configuration object.
func ChainConfigDigest(c *tag.Chain) (Digest, error) {
	raw, err := json.Marshal(ChainConfigObject(c))
	if err != nil {
		return Digest{}, err
	}
	canon, err := Canonicalize(raw)
	if err != nil {
		return Digest{}, err
	}
	return SHA256Digest(canon), nil
}

// ConfigDigest returns the Digest Object over the JCS form of a tag's
// configuration object.
func ConfigDigest(t *tag.Tag) (Digest, error) {
	raw, err := json.Marshal(ConfigObject(t))
	if err != nil {
		return Digest{}, err
	}
	c, err := Canonicalize(raw)
	if err != nil {
		return Digest{}, err
	}
	return SHA256Digest(c), nil
}

var modelRe = regexp.MustCompile(`^[^/\s]+/\S+$`)

// CheckIssuerURL checks that s is an HTTPS URL with a host and no query,
// fragment or user info, as the draft's `iss` is.
func CheckIssuerURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(s, "#") {
		return fmt.Errorf("%q is not an HTTPS URL without query, fragment or user info", s)
	}
	return nil
}

// CheckOrigin checks that s is an HTTPS origin: scheme and host (and port),
// with no path, query or fragment, as `agent_controller` is.
func CheckOrigin(s string) error {
	if err := CheckIssuerURL(s); err != nil {
		return fmt.Errorf("%q is not an HTTPS origin such as https://example.com", s)
	}
	if u, _ := url.Parse(s); u.Path != "" || u.Opaque != "" {
		return fmt.Errorf("%q has a path; the controller is an origin such as https://example.com", s)
	}
	return nil
}

// Aliases returns the agent_aliases of a tag: its id, then the SPIFFE ID and
// the Entra Agent ID it links, when they have the right shape.
func Aliases(t *tag.Tag) []string {
	out := []string{AliasTagPrefix + t.ID}
	for _, l := range identity.FromLinks(t.Links) {
		if !l.Valid {
			continue
		}
		switch l.Name {
		case identity.LinkSPIFFE:
			out = append(out, l.Value)
		case identity.LinkEntraAgent:
			out = append(out, AliasEntraPrefix+strings.ToLower(l.Value))
		}
	}
	return out
}

// NewJTI returns a random token id.
func NewJTI() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return b64.EncodeToString(b[:]), nil
}

// BuildClaims renders tag t, and the launch in o.Facts, as passport claims. It does
// not verify t: the caller does that first. The lifetime is o.TTL (at most 24
// hours, the draft's limit) cut at the tag's expiry.
func BuildClaims(t *tag.Tag, o Options) (*Claims, error) {
	if err := CheckIssuerURL(o.Issuer); err != nil {
		return nil, fmt.Errorf("issuer: %w", err)
	}
	if err := CheckOrigin(o.Controller); err != nil {
		return nil, fmt.Errorf("controller: %w", err)
	}
	if !modelRe.MatchString(o.Model) {
		return nil, fmt.Errorf("model %q: want vendor/model-id, for example examplevendor/model-2026-09", o.Model)
	}
	if len(o.Holder) != ed25519.PublicKeySize {
		return nil, errors.New("holder key missing")
	}
	now := o.Now
	if now.IsZero() {
		now = time.Now()
	}
	ttl := o.TTL
	if ttl <= 0 || ttl > MaxLifetime {
		return nil, fmt.Errorf("ttl %s: a passport lives at most %s", ttl, MaxLifetime)
	}
	exp := now.Add(ttl).Unix()
	if exp > t.ExpiresAt {
		exp = t.ExpiresAt
	}
	if o.Chain != nil && o.Chain.Leaf() != nil && exp > o.Chain.Expires().Unix() {
		exp = o.Chain.Expires().Unix()
	}
	if exp <= now.Unix() {
		return nil, errors.New("the tag has expired")
	}

	var cfg Digest
	if len(o.Config) > 0 {
		c, err := Canonicalize(o.Config)
		if err != nil {
			return nil, fmt.Errorf("config: %w", err)
		}
		cfg = SHA256Digest(c)
	} else if o.Chain != nil && o.Chain.Leaf() != nil {
		var err error
		if cfg, err = ChainConfigDigest(o.Chain); err != nil {
			return nil, err
		}
	} else {
		var err error
		if cfg, err = ConfigDigest(t); err != nil {
			return nil, err
		}
	}
	tools := o.Tools
	for _, tl := range tools {
		if tl.ID == ToolBOM {
			return nil, fmt.Errorf("tool %s is the agent BOM; pass it as the BOM digest", ToolBOM)
		}
	}
	if o.BOM != nil {
		if err := o.BOM.check(); err != nil {
			return nil, fmt.Errorf("bom: %w", err)
		}
		tools = append(append([]Tool(nil), tools...), Tool{ID: ToolBOM, Attestation: o.BOM})
	}
	build := Build{Model: o.Model, Config: cfg, Tools: tools}
	ext := &Ext{TagID: t.ID, KID: t.KID, Owner: t.Owner, Agent: t.Agent, Kind: t.Kind}
	if f := o.Facts; f != nil {
		if f.ExeSHA256 != "" {
			d, err := DigestFromHex(f.ExeSHA256)
			if err != nil {
				return nil, err
			}
			build.Code = &d
		}
		ext.LaunchID, ext.Host, ext.Launch = f.LaunchID, f.Host, f.Launch
	}
	if f := o.Facts; f != nil && identity.HasNamedLink(t.Links) && (f.Link == identity.StateVerified || f.Link == identity.StateMismatch) {
		ext.IdentityLink, ext.IdentityLinkID = f.Link, f.LinkID
	}
	jti := o.JTI
	if jti == "" {
		var err error
		if jti, err = NewJTI(); err != nil {
			return nil, err
		}
	}
	hk := HolderJWK(o.Holder)
	aliases := Aliases(t)
	if ch := o.Chain; ch != nil && ch.Leaf() != nil {
		leaf := ch.Leaf()
		ext.Receipt, ext.Chain, ext.ChainDepth, ext.SubAgent = leaf.ID, ch.Hash(), ch.Depth(), leaf.Agent
		aliases = append(aliases, AliasReceiptPrefix+leaf.ID)
	}
	c := &Claims{
		Iss: o.Issuer, Sub: ThumbprintURI(JWKThumbprint(hk)), Cnf: Cnf{JWK: hk},
		AgentController: o.Controller, AgentBuild: build, AgentAliases: aliases,
		Iat: now.Unix(), Exp: exp, JTI: jti, AgentTag: ext,
	}
	// The passport points at the tag's entry in the owner's Token Status List
	// (RFC-to-be 10100): revoking the tag turns the passport's status to
	// revoked too, and a verifier that fetches the list needs no agent-tag.
	if t.StatusRef() != nil {
		raw, err := json.Marshal(t.Status)
		if err != nil {
			return nil, err
		}
		c.Status = raw
	}
	return c, nil
}

// header is the protected header of a passport.
type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Sign signs claims as an Agent Passport: a compact JWS with EdDSA, typ
// agent-passport+jwt and the signing key's fingerprint as kid.
func Sign(priv ed25519.PrivateKey, c *Claims) (string, error) {
	h, err := json.Marshal(header{Alg: "EdDSA", Typ: Type, Kid: tag.Fingerprint(priv.Public().(ed25519.PublicKey))})
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(body)
	return input + "." + b64.EncodeToString(ed25519.Sign(priv, []byte(input))), nil
}

// Token is a parsed passport or claim set. Parsing checks nothing about
// trust; Check and VerifySignature do.
type Token struct {
	Claims Claims
	// Raw is the claim set as a generic object, to see members the typed
	// Claims drop (unknown agent_build members).
	Raw map[string]any
	// Signed is true for a JWS; Kid, Alg and Typ are its header.
	Signed        bool
	Kid, Alg, Typ string
	signingInput  []byte
	signature     []byte
}

// Parse reads a passport as a compact JWS, or a claim set as a JSON object.
func Parse(data string) (*Token, error) {
	data = strings.TrimSpace(data)
	if data == "" {
		return nil, errors.New("empty input")
	}
	var payload []byte
	t := &Token{}
	if strings.HasPrefix(data, "{") {
		payload = []byte(data)
	} else {
		parts := strings.Split(data, ".")
		if len(parts) != 3 {
			return nil, errors.New("not a passport: expected <header>.<claims>.<signature> or a JSON claim set")
		}
		hraw, err := b64.DecodeString(parts[0])
		if err != nil {
			return nil, errors.New("not a passport: header is not base64url")
		}
		var h map[string]json.RawMessage
		if err := json.Unmarshal(hraw, &h); err != nil {
			return nil, errors.New("not a passport: header is not a JSON object")
		}
		for _, k := range []string{"alg", "typ", "kid"} {
			if raw, ok := h[k]; ok {
				var s string
				if err := json.Unmarshal(raw, &s); err != nil {
					return nil, fmt.Errorf("not a passport: header %s is not a string", k)
				}
				switch k {
				case "alg":
					t.Alg = s
				case "typ":
					t.Typ = s
				case "kid":
					t.Kid = s
				}
			}
		}
		if _, ok := h["crit"]; ok {
			return nil, errors.New("header has a crit member, which is not supported")
		}
		if payload, err = b64.DecodeString(parts[1]); err != nil {
			return nil, errors.New("not a passport: claims are not base64url")
		}
		if t.signature, err = b64.DecodeString(parts[2]); err != nil {
			return nil, errors.New("not a passport: signature is not base64url")
		}
		t.signingInput = []byte(parts[0] + "." + parts[1])
		t.Signed = true
	}
	if err := json.Unmarshal(payload, &t.Claims); err != nil {
		return nil, fmt.Errorf("claims do not parse: %w", err)
	}
	if err := json.Unmarshal(payload, &t.Raw); err != nil {
		return nil, fmt.Errorf("claims do not parse: %w", err)
	}
	return t, nil
}

// VerifySignature reports whether pub made the signature. An unsigned claim
// set never verifies.
func (t *Token) VerifySignature(pub ed25519.PublicKey) bool {
	return t.Signed && len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, t.signingInput, t.signature)
}

// State of one check.
const (
	OK   = "ok"
	Fail = "fail"
	Skip = "skip"
)

// Check is the result of one validation step of the draft's section 4.6.
type Check struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

// Checks runs the offline validation steps of the draft's section 4.6 that
// need no key and no network: the header, the claims, the lifetime, the
// holder key and the build members. The signature, the controller document
// and the tag are checked by the caller.
func (t *Token) Checks(now time.Time) []Check {
	var out []Check
	add := func(name, state, format string, args ...any) {
		out = append(out, Check{Name: name, State: state, Detail: fmt.Sprintf(format, args...)})
	}
	c := &t.Claims

	if t.Signed {
		switch {
		case t.Typ != Type:
			add("header", Fail, "typ is %q, want %q", t.Typ, Type)
		case t.Alg != "EdDSA":
			add("header", Fail, "alg is %q; this verifier supports EdDSA only", t.Alg)
		case t.Kid == "":
			add("header", Fail, "no kid")
		default:
			add("header", OK, "typ %s, alg EdDSA, kid %s", Type, short(t.Kid))
		}
	}

	var missing []string
	need := func(name string, empty bool) {
		if empty {
			missing = append(missing, name)
		}
	}
	need("iss", c.Iss == "")
	need("sub", c.Sub == "")
	need("cnf", c.Cnf.JWK.X == "")
	need("agent_controller", c.AgentController == "")
	need("agent_build", c.AgentBuild.Model == "" && c.AgentBuild.Config.Val == "")
	need("iat", c.Iat == 0)
	need("exp", c.Exp == 0)
	need("jti", c.JTI == "")
	if len(missing) > 0 {
		add("claims", Fail, "missing %s", strings.Join(missing, ", "))
	} else {
		add("claims", OK, "iss, sub, cnf, agent_controller, agent_build, iat, exp and jti are present")
	}

	switch {
	case c.Iat == 0 || c.Exp == 0:
		add("lifetime", Fail, "no iat or exp")
	case c.Exp <= c.Iat:
		add("lifetime", Fail, "exp is not after iat")
	case time.Duration(c.Exp-c.Iat)*time.Second > MaxLifetime:
		add("lifetime", Fail, "lives %s, more than the 24 hours the draft allows", span(time.Duration(c.Exp-c.Iat)*time.Second))
	case !now.Before(time.Unix(c.Exp, 0)):
		add("lifetime", Fail, "expired at %s", time.Unix(c.Exp, 0).UTC().Format(time.RFC3339))
	case time.Unix(c.Iat, 0).After(now.Add(Skew)):
		add("lifetime", Fail, "issued in the future (%s)", time.Unix(c.Iat, 0).UTC().Format(time.RFC3339))
	default:
		add("lifetime", OK, "%s, expires %s", span(time.Duration(c.Exp-c.Iat)*time.Second), time.Unix(c.Exp, 0).UTC().Format(time.RFC3339))
	}

	switch {
	case c.Cnf.JWK.Kty != "OKP" || c.Cnf.JWK.Crv != "Ed25519":
		add("holder-key", Fail, "cnf.jwk is not an Ed25519 key (kty OKP, crv Ed25519)")
	case !strings.HasPrefix(c.Sub, ThumbprintURI("")):
		add("holder-key", Fail, "sub is not a JWK Thumbprint URI")
	case strings.TrimPrefix(c.Sub, ThumbprintURI("")) != JWKThumbprint(c.Cnf.JWK):
		add("holder-key", Fail, "the thumbprint of cnf.jwk is %s, sub says %s", JWKThumbprint(c.Cnf.JWK), strings.TrimPrefix(c.Sub, ThumbprintURI("")))
	default:
		add("holder-key", OK, "sub is the thumbprint of cnf.jwk (%s)", short(JWKThumbprint(c.Cnf.JWK)))
	}

	if err := CheckIssuerURL(c.Iss); err != nil {
		add("issuer", Fail, "iss: %v", err)
	} else if err := CheckOrigin(c.AgentController); err != nil {
		add("issuer", Fail, "agent_controller: %v", err)
	} else {
		add("issuer", OK, "iss %s, controller %s", c.Iss, c.AgentController)
	}

	out = append(out, t.buildCheck())
	return out
}

var buildMembers = map[string]bool{"model": true, "config": true, "tools": true, "code": true}

// buildCheck is the draft's step 7: an agent_build with a member the
// validator does not know is rejected.
func (t *Token) buildCheck() Check {
	fail := func(f string, a ...any) Check {
		return Check{Name: "build", State: Fail, Detail: fmt.Sprintf(f, a...)}
	}
	b := t.Claims.AgentBuild
	if raw, ok := t.Raw["agent_build"].(map[string]any); ok {
		var unknown []string
		for k := range raw {
			if !buildMembers[k] {
				unknown = append(unknown, k)
			}
		}
		sort.Strings(unknown)
		if len(unknown) > 0 {
			return fail("agent_build has the member %s, which this verifier does not know (the draft requires rejecting it)", strings.Join(unknown, ", "))
		}
	}
	if !modelRe.MatchString(b.Model) {
		return fail("model %q is not vendor/model-id", b.Model)
	}
	if err := b.Config.check(); err != nil {
		return fail("config: %v", err)
	}
	if b.Code != nil {
		if err := b.Code.check(); err != nil {
			return fail("code: %v", err)
		}
	}
	for _, tl := range b.Tools {
		if tl.ID == "" {
			return fail("a tool has no id")
		}
		if tl.Attestation != nil {
			if err := tl.Attestation.check(); err != nil {
				return fail("tool %s: %v", tl.ID, err)
			}
		}
	}
	d, err := b.Digest()
	if err != nil {
		return fail("%v", err)
	}
	return Check{Name: "build", State: OK, Detail: fmt.Sprintf("model %s, build digest sha-256:%s", b.Model, short(d.Val))}
}

// span formats a duration without zero units: 1h, 90m, 24h.
func span(d time.Duration) string {
	switch {
	case d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	}
	return d.String()
}

// short abbreviates a long identifier for display.
func short(s string) string {
	if len(s) > 16 {
		return s[:16] + "..."
	}
	return s
}

// CheckController checks the draft's section 4.5 against a controller
// document the caller fetched or read: iss must equal agent_controller or
// appear in the document's issuers.
func (t *Token) CheckController(doc []byte) Check {
	c := &t.Claims
	var d struct {
		Issuers []string `json:"issuers"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return Check{Name: "controller", State: Fail, Detail: "the controller document is not JSON: " + err.Error()}
	}
	if c.Iss == c.AgentController {
		return Check{Name: "controller", State: OK, Detail: "iss is the controller"}
	}
	for _, i := range d.Issuers {
		if i == c.Iss {
			return Check{Name: "controller", State: OK, Detail: c.AgentController + " lists " + c.Iss + " as an issuer"}
		}
	}
	return Check{Name: "controller", State: Fail, Detail: c.AgentController + " does not list " + c.Iss + " as an issuer (sharing an origin is not enough)"}
}

// AliasReceiptID returns the receipt id the passport names in its aliases:
// the last receipt of the chain the sub-agent runs under, or "".
func (c *Claims) AliasReceiptID() string {
	for _, a := range c.AgentAliases {
		if id, ok := strings.CutPrefix(a, AliasReceiptPrefix); ok && tag.IsReceiptID(id) {
			return id
		}
	}
	return ""
}

// AliasTagID returns the tag id the passport names in its aliases.
func (c *Claims) AliasTagID() string {
	for _, a := range c.AgentAliases {
		if id, ok := strings.CutPrefix(a, AliasTagPrefix); ok && tag.IsID(id) {
			return id
		}
	}
	return ""
}
