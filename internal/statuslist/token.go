package statuslist

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Type is the JWT "typ" of a Status List Token (draft section 5.1). It is part
// of the signed header, so a status list can never verify as a tag, a
// revocation list or a passport.
const Type = "statuslist+jwt"

// MediaType is the HTTP content type a status list is served with.
const MediaType = "application/statuslist+jwt"

const (
	maxURI     = 500
	jwsAlg     = "EdDSA"
	maxTokenSz = 8 << 20
)

// Ref is the "status_list" member of a Referenced Token's status claim: where
// to find the token's bits.
type Ref struct {
	Idx int64  `json:"idx"`
	URI string `json:"uri"`
}

// Claim is the "status" claim of a Referenced Token (draft section 6.2).
// Members other than status_list name other status mechanisms; this
// implementation does not know them and leaves them out.
type Claim struct {
	StatusList *Ref `json:"status_list,omitempty"`
}

// NewClaim returns the status claim that points at entry idx of the list uri.
func NewClaim(uri string, idx int64) *Claim {
	return &Claim{StatusList: &Ref{Idx: idx, URI: uri}}
}

// CheckURI checks that s is an absolute URI (RFC 3986) without control
// characters, spaces or a fragment, of a sane length.
func CheckURI(s string) error {
	if s == "" || len(s) > maxURI {
		return fmt.Errorf("uri must be 1-%d characters", maxURI)
	}
	for _, r := range s {
		if r <= ' ' || r == 0x7f {
			return errors.New("uri contains a space or control character")
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" {
		return fmt.Errorf("%q is not an absolute URI", s)
	}
	if u.Fragment != "" || strings.Contains(s, "#") {
		return fmt.Errorf("%q has a fragment", s)
	}
	return nil
}

// Validate checks a status claim. A claim without a status_list member
// refers to a mechanism this implementation does not know and is valid.
func (c *Claim) Validate() error {
	if c == nil || c.StatusList == nil {
		return nil
	}
	if c.StatusList.Idx < 0 {
		return fmt.Errorf("status_list.idx %d is negative", c.StatusList.Idx)
	}
	if err := CheckURI(c.StatusList.URI); err != nil {
		return fmt.Errorf("status_list.uri: %w", err)
	}
	return nil
}

// ParseClaim reads a status claim from JSON, as a passport carries it.
func ParseClaim(raw json.RawMessage) (*Claim, error) {
	var c Claim
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("status claim: %w", err)
	}
	if c.StatusList == nil {
		return nil, errors.New("status claim has no status_list member")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// ListClaim is the "status_list" claim of a Status List Token (section 4.2).
type ListClaim struct {
	Bits           int    `json:"bits"`
	LST            string `json:"lst"`
	AggregationURI string `json:"aggregation_uri,omitempty"`
}

// Ext is agent-tag's own claim of a status list, "agent_tag". Seq increases by
// one every time the owner signs the list, so a verifier can refuse a list
// older than one it has seen (the draft's iat only has second resolution).
// Other verifiers ignore the claim, as JWT requires.
type Ext struct {
	Seq int64 `json:"seq"`
}

// Claims is the claim set of a Status List Token.
type Claims struct {
	Sub        string    `json:"sub"`
	Iat        int64     `json:"iat"`
	Exp        int64     `json:"exp,omitempty"`
	TTL        int64     `json:"ttl,omitempty"`
	StatusList ListClaim `json:"status_list"`
	AgentTag   *Ext      `json:"agent_tag,omitempty"`
}

// header is the protected header of a Status List Token, in this order.
type header struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// Make returns the claims of a token that carries list: sub is the list's
// URI, iat the signing time. A zero ttl or exp is left out.
func Make(uri string, list *List, iat time.Time, ttl, exp time.Duration, seq int64) (Claims, error) {
	if err := CheckURI(uri); err != nil {
		return Claims{}, fmt.Errorf("status list uri: %w", err)
	}
	lst, err := list.Encode()
	if err != nil {
		return Claims{}, err
	}
	c := Claims{Sub: uri, Iat: iat.Unix(), TTL: int64(ttl / time.Second), StatusList: ListClaim{Bits: list.Bits(), LST: lst}}
	if exp > 0 {
		c.Exp = iat.Add(exp).Unix()
	}
	if seq > 0 {
		c.AgentTag = &Ext{Seq: seq}
	}
	return c, nil
}

// Sign signs claims as a Status List Token: a compact JWS with EdDSA, typ
// statuslist+jwt and kid as the key id (agent-tag uses the key's fingerprint).
func Sign(priv ed25519.PrivateKey, kid string, c Claims) (string, error) {
	if c.Sub == "" || c.Iat <= 0 {
		return "", errors.New("a status list token needs sub and iat")
	}
	if _, err := Decode(c.StatusList.Bits, c.StatusList.LST); err != nil {
		return "", err
	}
	h, err := json.Marshal(header{Alg: jwsAlg, Typ: Type, Kid: kid})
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

// Token is a parsed, not necessarily verified, Status List Token.
type Token struct {
	Claims
	// KID is the header's key id.
	KID   string
	Token string
	list  *List
	input []byte
	sig   []byte
}

// Parse decodes a Status List Token and checks everything that needs no key:
// the header (alg EdDSA, typ statuslist+jwt, no crit), the required claims
// and the list itself.
func Parse(token string) (*Token, error) {
	token = strings.TrimSpace(token)
	if len(token) > maxTokenSz {
		return nil, fmt.Errorf("%w: token is larger than %d bytes", ErrBadList, maxTokenSz)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected <header>.<payload>.<signature>", ErrBadList)
	}
	hraw, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header encoding", ErrBadList)
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(hraw, &members); err != nil {
		return nil, fmt.Errorf("%w: header is not a JSON object", ErrBadList)
	}
	if _, ok := members["crit"]; ok {
		return nil, fmt.Errorf("%w: unsupported critical header", ErrBadList)
	}
	var h header
	if err := json.Unmarshal(hraw, &h); err != nil {
		return nil, fmt.Errorf("%w: header members", ErrBadList)
	}
	if h.Alg != jwsAlg {
		return nil, fmt.Errorf("%w: unsupported alg %q", ErrBadList, h.Alg)
	}
	if h.Typ != Type {
		return nil, fmt.Errorf("%w: typ %q, want %q", ErrBadList, h.Typ, Type)
	}
	body, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload encoding", ErrBadList)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signature encoding", ErrBadList)
	}
	t := &Token{KID: h.Kid, Token: token, input: []byte(parts[0] + "." + parts[1]), sig: sig}
	if err := json.Unmarshal(body, &t.Claims); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid JSON", ErrBadList)
	}
	if err := CheckURI(t.Sub); err != nil {
		return nil, fmt.Errorf("%w: sub: %w", ErrBadList, err)
	}
	if t.Iat <= 0 {
		return nil, fmt.Errorf("%w: iat is required", ErrBadList)
	}
	if t.Exp < 0 || t.TTL < 0 {
		return nil, fmt.Errorf("%w: exp and ttl must be positive", ErrBadList)
	}
	if t.list, err = Decode(t.StatusList.Bits, t.StatusList.LST); err != nil {
		return nil, err
	}
	return t, nil
}

// VerifySignature reports whether pub made the token's signature.
func (t *Token) VerifySignature(pub ed25519.PublicKey) bool {
	return len(pub) == ed25519.PublicKeySize && ed25519.Verify(pub, t.input, t.sig)
}

// List returns the decoded bit array. Callers must not change it; use Edit.
func (t *Token) List() *List { return t.list }

// Edit returns a copy of the list that can be changed and signed again.
func (t *Token) Edit() *List {
	return &List{bits: t.list.bits, data: append([]byte(nil), t.list.data...)}
}

// Seq returns the agent-tag sequence number, 0 when the list has none (a list
// from another issuer).
func (t *Token) Seq() int64 {
	if t.AgentTag == nil {
		return 0
	}
	return t.AgentTag.Seq
}

// SignedAt returns the time the list was issued.
func (t *Token) SignedAt() time.Time { return time.Unix(t.Iat, 0).UTC() }

// Expired reports whether the list has an exp that has passed.
func (t *Token) Expired(now time.Time) bool { return t.Exp > 0 && now.Unix() >= t.Exp }

// Get returns the status of entry idx.
func (t *Token) Get(idx int64) (uint8, error) { return t.list.Get(idx) }

// Name describes a status value for messages.
func Name(v uint8) string {
	switch v {
	case Valid:
		return "valid"
	case Invalid:
		return "revoked"
	case Suspended:
		return "suspended"
	}
	return fmt.Sprintf("status %#02x", v)
}
