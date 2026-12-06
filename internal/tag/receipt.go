package tag

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
)

// Delegation receipts (spec section 17). A receipt lets the owner of a tag
// hand part of the tag's authority to a sub-agent: the receipt names the
// sub-agent, narrows the tag's purposes, routes and hosts, ends no later than
// its parent, keeps the owner as the principal, and commits to its parent by
// a hash, so that a chain tag -> receipt -> receipt can only get narrower.
// The shape follows the Delegation Receipt of draft-le-agent-passport-03 and
// the verification algorithm of draft-asor-wimse-agent-delegation-chain-03;
// docs/standards.md lists where agent-tag differs.
const (
	// ReceiptType is the "typ" of a receipt, signed by an owner key.
	ReceiptType = "agent-tag-receipt+jwt"
	// ReceiptVersion is the payload version of receipts.
	ReceiptVersion = 1

	// MaxReceiptDepth is the longest chain of receipts: draft-le-agent-passport-03
	// section 5.8 allows at most 8 per request.
	MaxReceiptDepth = 8
	// DefaultReceiptDepth is the max_depth the first receipt under a tag gets
	// when the issuer names none.
	DefaultReceiptDepth = 3
	// DefaultReceiptTTL caps the default lifetime of a receipt: the rest of
	// its parent's life, but at most this long.
	DefaultReceiptTTL = 24 * time.Hour

	maxReceiptPurposes = 8
	maxReceiptRoutes   = 16
	maxReceiptRoute    = 256
)

// Sentinel errors of receipts and chains. A chain error also wraps the
// errors of tags (ErrRevoked, ErrExpired, ErrBadSignature, ErrUntrustedKey,
// ErrNotYetValid, ErrHostNotAllow, ErrStatusBad) where the same thing went
// wrong.
var (
	// ErrReceiptBad reports a malformed receipt.
	ErrReceiptBad = errors.New("receipt invalid")
	// ErrWidened reports a receipt that grants more than its parent: a
	// purpose, route or host the parent does not cover, or a longer depth limit.
	ErrWidened = errors.New("receipt widens its parent")
	// ErrOutlives reports a receipt that expires after its parent.
	ErrOutlives = errors.New("receipt outlives its parent")
	// ErrPrincipalChanged reports a receipt of another owner or signed by
	// another key than the tag at the root of the chain.
	ErrPrincipalChanged = errors.New("receipt changes the principal")
	// ErrDepthExceeded reports a chain longer than a receipt allows.
	ErrDepthExceeded = errors.New("receipt chain is deeper than allowed")
	// ErrParentMismatch reports a receipt that does not commit to the parent
	// it is presented with (a spliced or reordered chain).
	ErrParentMismatch = errors.New("receipt does not commit to its parent")
)

// receiptError is an error of a receipt that reads as such but still matches
// the error of a tag it stands for (errors.Is(err, ErrExpired), ...).
type receiptError struct {
	msg string
	err error
}

func (e receiptError) Error() string { return e.msg }
func (e receiptError) Unwrap() error { return e.err }

var (
	errReceiptExpired = receiptError{"receipt expired", ErrExpired}
	errReceiptNotYet  = receiptError{"receipt is not valid yet", ErrNotYetValid}
	errReceiptRevoked = receiptError{"receipt revoked", ErrRevoked}
	errReceiptHost    = receiptError{"host not allowed by receipt", ErrHostNotAllow}
)

// ReceiptIDPattern matches a receipt id: "agr_" + the owner key's fingerprint
// (32 hex) + "_" + random (16 hex). Like a tag id it names the key, so the
// owner's revocation list can carry it.
var ReceiptIDPattern = regexp.MustCompile(`^agr_[0-9a-f]{32}_[0-9a-f]{16}$`)

// IsReceiptID reports whether s is a receipt id.
func IsReceiptID(s string) bool { return ReceiptIDPattern.MatchString(s) }

// NewReceiptID returns a fresh receipt id for an owner fingerprint.
func NewReceiptID(ownerFingerprint string) (string, error) {
	if !isHex(ownerFingerprint, 2*fingerprintBytes) {
		return "", fmt.Errorf("invalid owner fingerprint %q", ownerFingerprint)
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "agr_" + ownerFingerprint + "_" + hex.EncodeToString(b[:]), nil
}

// Receipt is the signed content of a delegation receipt. The owner key KID
// lets the sub-agent Agent act for the principal Owner under the tag Root,
// within Purposes, Routes and Hosts, until ExpiresAt. Parent is the id of
// the tag or receipt it narrows and ParentHash commits to that document's
// exact bytes. Depth counts receipts from the tag (the first receipt has
// depth 1); MaxDepth is the most receipts a chain through this one may have.
//
// An empty Purposes, Routes or Hosts means the receipt restricts nothing in
// that dimension, which only a parent that restricts nothing allows.
type Receipt struct {
	V          int      `json:"v"`
	ID         string   `json:"id"`
	KID        string   `json:"kid"`
	Owner      string   `json:"owner"`
	Agent      string   `json:"agent"`
	Root       string   `json:"root"`
	Parent     string   `json:"parent"`
	ParentHash string   `json:"par_hash"`
	Depth      int      `json:"depth"`
	MaxDepth   int      `json:"max_depth"`
	Purposes   []string `json:"purposes,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	Hosts      []string `json:"hosts,omitempty"`
	// ToolScope narrows the tool scope of the parent (ToolScope.Narrows).
	ToolScope *ToolScope        `json:"scope,omitempty"`
	IssuedAt  int64             `json:"iat"`
	ExpiresAt int64             `json:"exp"`
	Status    *statuslist.Claim `json:"status,omitempty"`

	// Token is the serialized receipt.
	Token  string `json:"-"`
	signed []byte
	sig    []byte
}

// StatusRef returns the status list entry the receipt points at, or nil.
func (r *Receipt) StatusRef() *statuslist.Ref {
	if r.Status == nil {
		return nil
	}
	return r.Status.StatusList
}

// Issued returns the issue time.
func (r *Receipt) Issued() time.Time { return time.Unix(r.IssuedAt, 0).UTC() }

// Expires returns the expiry time.
func (r *Receipt) Expires() time.Time { return time.Unix(r.ExpiresAt, 0).UTC() }

// Scope returns what the receipt restricts.
func (r *Receipt) Scope() Scope {
	return Scope{Purposes: r.Purposes, Routes: r.Routes, Hosts: r.Hosts}
}

// VerifySignature reports whether the receipt's signature verifies with pub.
func (r *Receipt) VerifySignature(pub ed25519.PublicKey) bool {
	return ed25519.Verify(pub, r.signed, r.sig)
}

// Scope is what a tag or a receipt lets an agent do. An empty list restricts
// nothing in its dimension.
type Scope struct {
	// Purposes are the purposes the agent may act for. A tag's purpose is a
	// set of one.
	Purposes []string
	// Routes are request path prefixes, as the gateway's policy matches them.
	Routes []string
	// Hosts are the machines the agent may run on, as in a tag.
	Hosts []string
}

// ScopeOf returns what a tag restricts: its purpose and its hosts. A tag has
// no routes of its own; the gateway's policy restricts those.
func ScopeOf(t *Tag) Scope {
	s := Scope{Hosts: t.Hosts}
	if t.Purpose != "" {
		s.Purposes = []string{t.Purpose}
	}
	return s
}

// Narrows reports whether child is no wider than s in every dimension, and
// otherwise returns an error that wraps ErrWidened and names the dimension
// and the first entry that is not covered. A dimension that s restricts must
// be restricted by the child too: absence means unbounded, which is wider.
func (s Scope) Narrows(child Scope) error {
	if len(s.Purposes) > 0 {
		if len(child.Purposes) == 0 {
			return fmt.Errorf("%w: purposes (the parent allows %s, the receipt names none)", ErrWidened, quoteList(s.Purposes))
		}
		for _, p := range child.Purposes {
			if !contains(s.Purposes, p) {
				return fmt.Errorf("%w: purpose %q (the parent allows %s)", ErrWidened, p, quoteList(s.Purposes))
			}
		}
	}
	if len(s.Routes) > 0 {
		if len(child.Routes) == 0 {
			return fmt.Errorf("%w: routes (the parent allows %s, the receipt names none)", ErrWidened, strings.Join(s.Routes, ", "))
		}
		for _, c := range child.Routes {
			if !routeCovered(s.Routes, c) {
				return fmt.Errorf("%w: route %q (the parent allows %s)", ErrWidened, c, strings.Join(s.Routes, ", "))
			}
		}
	}
	if len(s.Hosts) > 0 {
		if len(child.Hosts) == 0 {
			return fmt.Errorf("%w: hosts (the parent allows %s, the receipt names none)", ErrWidened, strings.Join(s.Hosts, ", "))
		}
		for _, c := range child.Hosts {
			if !hostCovered(s.Hosts, c) {
				return fmt.Errorf("%w: host %q (the parent allows %s)", ErrWidened, c, strings.Join(s.Hosts, ", "))
			}
		}
	}
	return nil
}

func quoteList(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = fmt.Sprintf("%q", s)
	}
	return strings.Join(q, ", ")
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// routeCovered reports whether the route c lies inside one of the parent's
// routes: the gateway matches a route as a prefix of the request path, so a
// narrower route has a parent route as a prefix.
func routeCovered(parent []string, c string) bool {
	for _, p := range parent {
		if strings.HasPrefix(c, p) {
			return true
		}
	}
	return false
}

// hostCovered reports whether the host entry c is covered by an entry of the
// parent: the same name, or a name under a "*.suffix" entry. Names compare
// without case and without a trailing dot.
func hostCovered(parent []string, c string) bool {
	c = normHost(c)
	for _, p := range parent {
		p = normHost(p)
		if p == c {
			return true
		}
		if suffix, ok := strings.CutPrefix(p, "*"); ok && strings.HasPrefix(suffix, ".") {
			if strings.HasSuffix(strings.TrimPrefix(c, "*"), suffix) {
				return true
			}
		}
	}
	return false
}

func normHost(h string) string { return strings.ToLower(strings.TrimSuffix(h, ".")) }

// RoutesAllow reports whether a request path is inside the routes: no routes
// restrict nothing, otherwise the path must start with one of them and must
// have no "." or ".." segment that could climb out of it.
func RoutesAllow(routes []string, path string) bool {
	if len(routes) == 0 {
		return true
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	for _, r := range routes {
		if strings.HasPrefix(path, r) {
			return true
		}
	}
	return false
}

// HashToken returns the SHA-256 of a serialized tag or receipt, the bytes
// that a child receipt commits to.
func HashToken(token string) [sha256.Size]byte {
	return sha256.Sum256([]byte(strings.TrimSpace(token)))
}

// ParentHash returns the par_hash a child of the tag or receipt with this
// serialization carries: the SHA-256 of its compact serialization, base64url
// without padding (the digest of draft-le-agent-passport-03 section 5.2).
func ParentHash(token string) string {
	h := HashToken(token)
	return b64.EncodeToString(h[:])
}

// ChainHash returns the hash that names a chain in the launch log and the
// launch certificate: the SHA-256 of the leaf receipt, in lowercase hex.
// Every receipt commits to its parent, so the leaf's hash commits to the
// whole chain.
func ChainHash(leafToken string) string {
	h := HashToken(leafToken)
	return hex.EncodeToString(h[:])
}

var chainHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsChainHash reports whether s has the shape of a chain hash.
func IsChainHash(s string) bool { return chainHashPattern.MatchString(s) }

func (r *Receipt) validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrReceiptBad, fmt.Sprintf(format, args...))
	}
	switch {
	case r.V != ReceiptVersion:
		return bad("unsupported version %d", r.V)
	case !ReceiptIDPattern.MatchString(r.ID):
		return bad("invalid id %q", r.ID)
	case !isHex(r.KID, 2*fingerprintBytes) || r.ID[4:36] != r.KID:
		return bad("id does not match kid")
	case !IDPatternV2.MatchString(r.Root):
		return bad("root must be a format 2 tag id")
	case !IDPatternV2.MatchString(r.Parent) && !ReceiptIDPattern.MatchString(r.Parent):
		return bad("parent must be a format 2 tag id or a receipt id")
	case r.Parent == r.ID:
		return bad("a receipt cannot be its own parent")
	case r.Depth < 1 || r.Depth > MaxReceiptDepth:
		return bad("depth must be 1-%d", MaxReceiptDepth)
	case r.MaxDepth < 1 || r.MaxDepth > MaxReceiptDepth:
		return bad("max_depth must be 1-%d", MaxReceiptDepth)
	case r.IssuedAt <= 0 || r.ExpiresAt <= r.IssuedAt:
		return bad("invalid iat/exp")
	}
	if raw, err := b64.DecodeString(r.ParentHash); err != nil || len(raw) != sha256.Size {
		return bad("par_hash must be the base64url SHA-256 of the parent")
	}
	if err := checkText("owner", r.Owner, 1, maxOwner); err != nil {
		return fmt.Errorf("%w: %w", ErrReceiptBad, err)
	}
	if err := checkText("agent", r.Agent, 1, maxAgent); err != nil {
		return fmt.Errorf("%w: %w", ErrReceiptBad, err)
	}
	if len(r.Purposes) > maxReceiptPurposes {
		return bad("too many purposes")
	}
	for _, p := range r.Purposes {
		if err := checkText("purposes entry", p, 1, maxPurpose); err != nil {
			return fmt.Errorf("%w: %w", ErrReceiptBad, err)
		}
	}
	if len(r.Routes) > maxReceiptRoutes {
		return bad("too many routes")
	}
	for _, p := range r.Routes {
		if err := checkText("routes entry", p, 1, maxReceiptRoute); err != nil {
			return fmt.Errorf("%w: %w", ErrReceiptBad, err)
		}
		if !strings.HasPrefix(p, "/") {
			return bad("route %q must start with \"/\"", p)
		}
	}
	if len(r.Hosts) > maxHosts {
		return bad("too many hosts")
	}
	for _, h := range r.Hosts {
		if err := checkText("hosts entry", h, 1, maxHost); err != nil {
			return fmt.Errorf("%w: %w", ErrReceiptBad, err)
		}
	}
	if err := r.ToolScope.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrReceiptBad, err)
	}
	if err := r.Status.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrReceiptBad, err)
	}
	return nil
}

// SignReceipt validates a receipt and signs it with the owner key. It sets V
// and KID; the other members come from r. It does not check the receipt
// against a parent: Chain.Extend does that.
func SignReceipt(priv ed25519.PrivateKey, r Receipt) (string, error) {
	r.V, r.KID = ReceiptVersion, Fingerprint(priv.Public().(ed25519.PublicKey))
	if err := r.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	return sealJWS(ReceiptType, priv, raw)
}

// IsReceiptToken reports whether s looks like a serialized receipt: a
// compact JWS whose header names the receipt type.
func IsReceiptToken(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "eyJ") || strings.Count(s, ".") != 2 || strings.ContainsAny(s, `/\ `) {
		return false
	}
	hraw, err := b64.DecodeString(s[:strings.IndexByte(s, '.')])
	if err != nil {
		return false
	}
	var h jwsHeader
	return json.Unmarshal(hraw, &h) == nil && h.Typ == ReceiptType
}

// ParseReceipt decodes a receipt and checks its structure. It does not
// verify the signature or anything about trust: VerifyReceipts does.
func ParseReceipt(token string) (*Receipt, error) {
	j, err := openJWS(ReceiptType, token, ErrReceiptBad)
	if err != nil {
		return nil, err
	}
	var r Receipt
	if err := json.Unmarshal(j.raw, &r); err != nil {
		return nil, fmt.Errorf("%w: payload is not valid JSON", ErrReceiptBad)
	}
	if err := r.validate(); err != nil {
		return nil, err
	}
	if r.KID != j.kid {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrReceiptBad)
	}
	r.Token, r.signed, r.sig = strings.TrimSpace(token), j.signed, j.sig
	return &r, nil
}

// ChainError says which document of a chain failed: Hop 0 is the tag, hop n
// the n-th receipt. Err is one of the errors above or an error of a tag.
type ChainError struct {
	Hop int
	ID  string
	Err error
}

func (e *ChainError) Error() string {
	if e.Hop == 0 {
		return fmt.Sprintf("tag %s: %v", e.ID, e.Err)
	}
	return fmt.Sprintf("receipt %d (%s): %v", e.Hop, e.ID, e.Err)
}

// Unwrap returns the underlying error.
func (e *ChainError) Unwrap() error { return e.Err }

// Reasons of a chain failure, the stable words the CLI's JSON, the launch
// log and the gateway ("receipt-" followed by the word) use.
const (
	ReceiptReasonMalformed         = "malformed"
	ReceiptReasonUntrustedKey      = "untrusted-key"
	ReceiptReasonBadSignature      = "bad-signature"
	ReceiptReasonExpired           = "expired"
	ReceiptReasonNotYetValid       = "not-yet-valid"
	ReceiptReasonRevoked           = "revoked"
	ReceiptReasonHost              = "host"
	ReceiptReasonStatus            = "status-unusable"
	ReceiptReasonWidened           = "widened"
	ReceiptReasonScopeWidened      = "scope-widened"
	ReceiptReasonOutlives          = "outlives-parent"
	ReceiptReasonPrincipalChanged  = "principal-changed"
	ReceiptReasonDepthExceeded     = "depth-exceeded"
	ReceiptReasonParentMismatch    = "parent-mismatch"
	ReceiptReasonTag               = "tag-invalid"
	ReceiptReasonChainHashMismatch = "chain-mismatch"
)

// ReceiptReason returns the reason word for a chain error, "malformed" for
// an error it does not know.
func ReceiptReason(err error) string {
	var ce *ChainError
	if errors.As(err, &ce) && ce.Hop == 0 {
		return ReceiptReasonTag
	}
	switch {
	case errors.Is(err, ErrScopeWidened):
		return ReceiptReasonScopeWidened
	case errors.Is(err, ErrWidened):
		return ReceiptReasonWidened
	case errors.Is(err, ErrOutlives):
		return ReceiptReasonOutlives
	case errors.Is(err, ErrPrincipalChanged):
		return ReceiptReasonPrincipalChanged
	case errors.Is(err, ErrDepthExceeded):
		return ReceiptReasonDepthExceeded
	case errors.Is(err, ErrParentMismatch):
		return ReceiptReasonParentMismatch
	case errors.Is(err, ErrRevoked):
		return ReceiptReasonRevoked
	case errors.Is(err, ErrExpired):
		return ReceiptReasonExpired
	case errors.Is(err, ErrNotYetValid):
		return ReceiptReasonNotYetValid
	case errors.Is(err, ErrUntrustedKey):
		return ReceiptReasonUntrustedKey
	case errors.Is(err, ErrBadSignature):
		return ReceiptReasonBadSignature
	case errors.Is(err, ErrHostNotAllow):
		return ReceiptReasonHost
	case errors.Is(err, ErrStatusBad):
		return ReceiptReasonStatus
	}
	return ReceiptReasonMalformed
}

// Chain is a verified chain: the tag at its root and the receipts from the
// first to the leaf.
type Chain struct {
	Root     *Tag
	Receipts []*Receipt
}

// Leaf returns the last receipt, or nil for a chain of the tag alone.
func (c *Chain) Leaf() *Receipt {
	if len(c.Receipts) == 0 {
		return nil
	}
	return c.Receipts[len(c.Receipts)-1]
}

// Hash returns the chain hash of the leaf receipt, empty without receipts.
func (c *Chain) Hash() string {
	if l := c.Leaf(); l != nil {
		return ChainHash(l.Token)
	}
	return ""
}

// Depth returns the number of receipts.
func (c *Chain) Depth() int { return len(c.Receipts) }

// Agent returns the name of the agent the chain ends at: the leaf's, or the
// tag's agent.
func (c *Chain) Agent() string {
	if l := c.Leaf(); l != nil {
		return l.Agent
	}
	return c.Root.Agent
}

// Scope returns what the end of the chain may do: the leaf's scope, which
// every receipt narrowed from the tag's.
func (c *Chain) Scope() Scope {
	if l := c.Leaf(); l != nil {
		return l.Scope()
	}
	return ScopeOf(c.Root)
}

// ToolScope returns the tool scope the end of the chain is held to: the
// leaf's, which every receipt narrowed from the tag's. Nil restricts nothing.
func (c *Chain) ToolScope() *ToolScope {
	if l := c.Leaf(); l != nil {
		return l.ToolScope
	}
	return c.Root.ToolScope
}

// Expires returns when the chain ends: the leaf's expiry, which no receipt
// exceeds its parent's.
func (c *Chain) Expires() time.Time {
	if l := c.Leaf(); l != nil {
		return l.Expires()
	}
	return c.Root.Expires()
}

// Tokens returns the serialized receipts, root to leaf.
func (c *Chain) Tokens() []string {
	out := make([]string, len(c.Receipts))
	for i, r := range c.Receipts {
		out[i] = r.Token
	}
	return out
}

// ChainOptions control chain verification. The zero value of Now means
// time.Now().
type ChainOptions struct {
	Now time.Time
	// Host is this machine's name, checked against the tag's and every
	// receipt's hosts, as VerifyOptions.Host is for a tag.
	Host string
	// AnyHost skips the hosts checks, as VerifyOptions.AnyHost does.
	AnyHost bool
	// Revocations is consulted for the tag and every receipt.
	Revocations RevocationChecker
	// Statuses is consulted for every document with a status claim.
	Statuses statuslist.Source
	// MinVersion refuses a tag of an older format (0 accepts all).
	MinVersion int
}

// VerifyChain verifies the tag and the receipts under it, in order, and
// returns the first failure as a *ChainError. See VerifyReceipts for the
// checks.
func VerifyChain(tagToken string, receiptTokens []string, trust TrustSet, opts ChainOptions) (*Chain, error) {
	t, err := Verify(tagToken, trust, VerifyOptions{Now: opts.Now, Host: opts.Host, AnyHost: opts.AnyHost, Revocations: opts.Revocations, MinVersion: opts.MinVersion, Statuses: opts.Statuses})
	if err != nil {
		id := ""
		if t != nil {
			id = t.ID
		}
		return nil, &ChainError{Hop: 0, ID: id, Err: err}
	}
	return VerifyReceipts(t, receiptTokens, trust, opts)
}

// VerifyReceipts verifies the receipts of a chain whose tag root the caller
// has verified. For each receipt, root to leaf, it checks, and stops at the
// first failure:
//
//  1. the receipt parses, and the key that signed it is trusted and verifies
//     the signature;
//  2. the principal: the receipt names the tag's id as its root, the tag's
//     owner, and is signed by the tag's key (ErrPrincipalChanged);
//  3. the link: it names the previous document as its parent, commits to its
//     exact bytes with par_hash, and has depth equal to its position
//     (ErrParentMismatch);
//  4. the depth: depth at most max_depth, max_depth no larger than the
//     parent's, and at most MaxReceiptDepth receipts (ErrDepthExceeded,
//     ErrWidened for a raised limit);
//  5. attenuation: the receipt expires no later than its parent
//     (ErrOutlives), and its purposes, routes and hosts are no wider
//     (ErrWidened), and its tool scope is no wider (ErrScopeWidened);
//  6. validity: not expired and not issued in the future (ErrExpired,
//     ErrNotYetValid), hosts allow this host (ErrHostNotAllow);
//  7. revocation: neither the revocation list nor a status list revokes it
//     (ErrRevoked, ErrStatusBad).
func VerifyReceipts(root *Tag, receiptTokens []string, trust TrustSet, opts ChainOptions) (*Chain, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	chain := &Chain{Root: root}
	prevID, prevToken := root.ID, root.Token
	prevScope, prevExp, prevMax := ScopeOf(root), root.ExpiresAt, MaxReceiptDepth
	prevTools := root.ToolScope
	if len(receiptTokens) > MaxReceiptDepth {
		return nil, &ChainError{Hop: MaxReceiptDepth + 1, Err: fmt.Errorf("%w: %d receipts, at most %d", ErrDepthExceeded, len(receiptTokens), MaxReceiptDepth)}
	}
	for i, tok := range receiptTokens {
		hop := i + 1
		r, err := ParseReceipt(tok)
		if err != nil {
			return nil, &ChainError{Hop: hop, Err: err}
		}
		fail := func(err error) (*Chain, error) { return nil, &ChainError{Hop: hop, ID: r.ID, Err: err} }
		pub, ok := trust.Lookup(r.KID)
		if !ok {
			return fail(fmt.Errorf("%w: %s", ErrUntrustedKey, r.KID))
		}
		if !r.VerifySignature(pub) {
			return fail(ErrBadSignature)
		}
		if r.Root != root.ID || r.Owner != root.Owner || r.KID != root.KID {
			return fail(fmt.Errorf("%w: the tag %s belongs to owner %q and key %s, the receipt says root %s, owner %q, key %s",
				ErrPrincipalChanged, root.ID, root.Owner, ShortKeyID(root.KID), r.Root, r.Owner, ShortKeyID(r.KID)))
		}
		want := ParentHash(prevToken)
		if r.Parent != prevID || r.Depth != hop || subtle.ConstantTimeCompare([]byte(r.ParentHash), []byte(want)) != 1 {
			return fail(fmt.Errorf("%w: it is hop %d under %s, the receipt says depth %d under %s", ErrParentMismatch, hop, prevID, r.Depth, r.Parent))
		}
		switch {
		case r.Depth > r.MaxDepth:
			return fail(fmt.Errorf("%w: depth %d, the receipt allows chains of at most %d", ErrDepthExceeded, r.Depth, r.MaxDepth))
		case r.MaxDepth > prevMax:
			return fail(fmt.Errorf("%w: max_depth %d, the parent allows %d", ErrWidened, r.MaxDepth, prevMax))
		}
		if r.ExpiresAt > prevExp {
			return fail(fmt.Errorf("%w: expires %s, the parent expires %s", ErrOutlives, r.Expires().Format(time.RFC3339), time.Unix(prevExp, 0).UTC().Format(time.RFC3339)))
		}
		if err := prevScope.Narrows(r.Scope()); err != nil {
			return fail(err)
		}
		if err := prevTools.Narrows(r.ToolScope); err != nil {
			return fail(err)
		}
		if now.Unix() >= r.ExpiresAt {
			return fail(fmt.Errorf("%w at %s", errReceiptExpired, r.Expires().Format(time.RFC3339)))
		}
		if now.Add(maxClockSkew).Unix() < r.IssuedAt {
			return fail(fmt.Errorf("%w (issued %s)", errReceiptNotYet, r.Issued().Format(time.RFC3339)))
		}
		if len(r.Hosts) > 0 && !opts.AnyHost && (opts.Host == "" || !HostAllowed(r.Hosts, opts.Host)) {
			return fail(fmt.Errorf("%w: %q", errReceiptHost, opts.Host))
		}
		if opts.Revocations != nil && opts.Revocations.IsRevoked(r.ID) {
			return fail(fmt.Errorf("%w: %s", errReceiptRevoked, r.ID))
		}
		if ref := r.StatusRef(); ref != nil && opts.Statuses != nil {
			res, err := opts.Statuses.Lookup(r.KID, *ref, now)
			if err != nil {
				return fail(fmt.Errorf("%w: %w", ErrStatusBad, err))
			}
			if res.Found && res.Value != statuslist.Valid {
				return fail(fmt.Errorf("%w: %s (the status list %s says %s at index %d)", errReceiptRevoked, r.ID, ref.URI, statuslist.Name(res.Value), ref.Idx))
			}
		}
		chain.Receipts = append(chain.Receipts, r)
		prevID, prevToken, prevScope, prevExp, prevMax, prevTools = r.ID, r.Token, r.Scope(), r.ExpiresAt, r.MaxDepth, r.ToolScope
	}
	return chain, nil
}

// ReceiptRequest is what an owner asks of Extend: the sub-agent and how far
// to narrow. Empty lists inherit the parent's restriction; a zero TTL is the
// rest of the parent's life (at most DefaultReceiptTTL); a zero MaxDepth is
// the parent's limit, or DefaultReceiptDepth under a tag.
type ReceiptRequest struct {
	Agent    string
	Purposes []string
	Routes   []string
	Hosts    []string
	// ToolScope narrows the parent's tool scope; nil inherits it.
	ToolScope *ToolScope
	TTL       time.Duration
	MaxDepth  int
	Status    *statuslist.Claim
}

// Extend builds the unsigned payload of a receipt that narrows the end of
// the chain (the leaf, or the tag when the chain has no receipts), refusing
// a request that would widen it: a purpose, route or host the parent does
// not cover, a lifetime past the parent's, a longer depth limit, or a chain
// deeper than the parent allows. The id is for the caller to create with
// NewReceiptID; Extend leaves it empty.
func (c *Chain) Extend(req ReceiptRequest, now time.Time) (Receipt, error) {
	parentToken, parentID := c.Root.Token, c.Root.ID
	parentExp, parentMax, depth := c.Root.ExpiresAt, MaxReceiptDepth, 1
	if l := c.Leaf(); l != nil {
		parentToken, parentID, parentExp, parentMax, depth = l.Token, l.ID, l.ExpiresAt, l.MaxDepth, l.Depth+1
	}
	if depth > MaxReceiptDepth || depth > parentMax {
		return Receipt{}, fmt.Errorf("%w: this would be receipt %d, the chain allows at most %d", ErrDepthExceeded, depth, min(parentMax, MaxReceiptDepth))
	}
	maxDepth := req.MaxDepth
	switch {
	case maxDepth == 0 && c.Leaf() == nil:
		maxDepth = min(DefaultReceiptDepth, MaxReceiptDepth)
	case maxDepth == 0:
		maxDepth = parentMax
	case maxDepth < 0 || maxDepth > MaxReceiptDepth:
		return Receipt{}, fmt.Errorf("%w: max-depth must be 1-%d", ErrDepthExceeded, MaxReceiptDepth)
	case c.Leaf() != nil && maxDepth > parentMax:
		return Receipt{}, fmt.Errorf("%w: max-depth %d, the parent allows %d", ErrWidened, maxDepth, parentMax)
	}
	if maxDepth < depth {
		return Receipt{}, fmt.Errorf("%w: max-depth %d would forbid this receipt, which is number %d", ErrDepthExceeded, maxDepth, depth)
	}
	scope := c.Scope()
	pick := func(asked, inherited []string) []string {
		if len(asked) > 0 {
			return asked
		}
		return inherited
	}
	child := Scope{Purposes: pick(req.Purposes, scope.Purposes), Routes: pick(req.Routes, scope.Routes), Hosts: pick(req.Hosts, scope.Hosts)}
	if err := scope.Narrows(child); err != nil {
		return Receipt{}, err
	}
	toolScope := req.ToolScope
	if toolScope == nil {
		toolScope = c.ToolScope()
	}
	if err := c.ToolScope().Narrows(toolScope); err != nil {
		return Receipt{}, err
	}
	exp := now.Add(min(DefaultReceiptTTL, time.Unix(parentExp, 0).Sub(now))).Unix()
	if req.TTL > 0 {
		exp = now.Add(req.TTL).Unix()
		if exp > parentExp {
			return Receipt{}, fmt.Errorf("%w: a lifetime of %s ends %s, the parent ends %s", ErrOutlives, req.TTL,
				time.Unix(exp, 0).UTC().Format(time.RFC3339), time.Unix(parentExp, 0).UTC().Format(time.RFC3339))
		}
	}
	if exp <= now.Unix() {
		return Receipt{}, fmt.Errorf("%w: the parent has expired", errReceiptExpired)
	}
	return Receipt{
		V: ReceiptVersion, KID: c.Root.KID, Owner: c.Root.Owner, Agent: req.Agent, Root: c.Root.ID,
		Parent: parentID, ParentHash: ParentHash(parentToken), Depth: depth, MaxDepth: maxDepth,
		Purposes: child.Purposes, Routes: child.Routes, Hosts: child.Hosts, ToolScope: toolScope,
		IssuedAt: now.Unix(), ExpiresAt: exp, Status: req.Status,
	}, nil
}
