package tag

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/statuslist"
)

const (
	// Version is the tag format version this package issues: a compact JWS
	// with a 128-bit key fingerprint and optional bindings.
	Version = 2
	// Version1 is the legacy format: "agt1.<payload>.<signature>" with a
	// 48-bit key id. It is still accepted by Verify.
	Version1 = 1
	// TokenPrefix starts every version 1 tag.
	TokenPrefix = "agt1"

	tagDomain = "agent-tag/v1/tag\x00"

	maxClockSkew = 5 * time.Minute

	maxOwner    = 200
	maxAgent    = 100
	maxKind     = 64
	maxPurpose  = 500
	maxHosts    = 32
	maxHost     = 253
	maxBindings = 32
	maxBinding  = 256
	maxLaunch   = 16
	maxModes    = 3
	maxLinks    = 16
	maxLinkVal  = 500
)

// IDPattern matches a version 1 tag id: "agt_" + short key id (12 hex) + "_"
// + random (12 hex).
var IDPattern = regexp.MustCompile(`^agt_[0-9a-f]{12}_[0-9a-f]{12}$`)

// IDPatternV2 matches a version 2 tag id: "agt2_" + fingerprint (32 hex) +
// "_" + random (16 hex). Because the key id is part of the tag id, any EDR
// that records a command line or file name containing a tag id also records
// which owner key the tag claims.
var IDPatternV2 = regexp.MustCompile(`^agt2_[0-9a-f]{32}_[0-9a-f]{16}$`)

var (
	bindingPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*:.+$`)
	launchPattern  = regexp.MustCompile(`^[a-z][a-z0-9-]*(:[a-z0-9][a-z0-9._-]{0,63})?$`)
	linkKeyPattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
)

// IsID reports whether s is a tag id of either format.
func IsID(s string) bool { return IDPattern.MatchString(s) || IDPatternV2.MatchString(s) }

// Sentinel errors returned (wrapped) by Parse and Verify.
var (
	ErrMalformed     = errors.New("malformed tag")
	ErrUntrustedKey  = errors.New("signing key is not trusted")
	ErrBadSignature  = errors.New("signature does not verify")
	ErrExpired       = errors.New("tag expired")
	ErrNotYetValid   = errors.New("tag is not valid yet")
	ErrRevoked       = errors.New("tag revoked")
	ErrHostNotAllow  = errors.New("host not allowed by tag")
	ErrRevocationBad = errors.New("revocation list invalid")
	ErrStatusBad     = errors.New("status list cannot be used")
	ErrOldVersion    = errors.New("tag format version not allowed")
)

// IdentityRequired is the only value of the identity binding.
const IdentityRequired = "required"

// Payload is the signed content of a tag. Users, Exe, Launch, Modes, Listen, Config, Identity,
// Links and Status are version 2 members; a version 1 tag never has them. Status is the
// Token Status List claim (RFC-to-be 10100): where the owner's status list
// keeps the bit that says whether this tag is revoked. Verifiers that do not
// know the claim ignore it.
type Payload struct {
	V         int      `json:"v"`
	ID        string   `json:"id"`
	KID       string   `json:"kid"`
	Owner     string   `json:"owner"`
	Agent     string   `json:"agent"`
	Kind      string   `json:"kind,omitempty"`
	Purpose   string   `json:"purpose,omitempty"`
	IssuedAt  int64    `json:"iat"`
	ExpiresAt int64    `json:"exp"`
	Hosts     []string `json:"hosts,omitempty"`
	Users     []string `json:"users,omitempty"`
	Exe       []string `json:"exe,omitempty"`
	Launch    []string `json:"launch,omitempty"`
	Modes     []string `json:"modes,omitempty"`
	// Listen is the listen binding: how the process may listen on the network,
	// ListenLoopback (only on loopback addresses) or ListenAny (on any
	// address). It is for a local model runner or a daemon; the reconciler
	// checks it against the listening sockets 'scan' read.
	Listen string `json:"listen,omitempty"`
	Config string `json:"config,omitempty"`
	// Identity is the identity binding: IdentityRequired makes a launch
	// (run, attach) refuse to start unless the launcher verified a token of
	// the identity system the tag's spiffe_id or entra_agent_id link names.
	Identity string `json:"identity,omitempty"`
	// Identities, Repos and Requesters are the cloud claims, for an agent that
	// does not run on an endpoint (cloud.go): the GitHub identities the tag
	// names, the repositories they may work in and the people who may ask
	// them to.
	Identities []string          `json:"identities,omitempty"`
	Repos      []string          `json:"repos,omitempty"`
	Requesters []string          `json:"requesters,omitempty"`
	Links      map[string]string `json:"links,omitempty"`
	// ToolScope is the "scope" claim: what the agent may do (ToolScope).
	ToolScope *ToolScope        `json:"scope,omitempty"`
	Status    *statuslist.Claim `json:"status,omitempty"`
}

// StatusRef returns the status list entry the tag points at, or nil.
func (p *Payload) StatusRef() *statuslist.Ref {
	if p.Status == nil {
		return nil
	}
	return p.Status.StatusList
}

// HasBindings reports whether the payload restricts users, executables,
// launch modes, permission modes, the config gate or the identity token (hosts
// are checked by Verify itself). The tool scope is not a binding of the launch:
// the hook and the gateway enforce it per call.
func (p *Payload) HasBindings() bool {
	return len(p.Users) > 0 || len(p.Exe) > 0 || len(p.Launch) > 0 || len(p.Modes) > 0 || p.Listen != "" || p.Config != "" || p.Identity != ""
}

// Tag is a parsed, not necessarily verified, tag.
type Tag struct {
	Payload
	Token  string
	signed []byte // the bytes the signature covers
	sig    []byte
}

// Issued returns the issue time.
func (t *Tag) Issued() time.Time { return time.Unix(t.IssuedAt, 0).UTC() }

// Expires returns the expiry time.
func (t *Tag) Expires() time.Time { return time.Unix(t.ExpiresAt, 0).UTC() }

// NewID returns a fresh tag id for the given key id: a version 2 id for a
// 32 hex character fingerprint, a version 1 id for a 12 character short id.
func NewID(kid string) (string, error) {
	switch {
	case isHex(kid, 2*fingerprintBytes):
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return "agt2_" + kid + "_" + hex.EncodeToString(b[:]), nil
	case isHex(kid, 2*kidBytes):
		var b [6]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		return "agt_" + kid + "_" + hex.EncodeToString(b[:]), nil
	}
	return "", fmt.Errorf("invalid key id %q", kid)
}

// KeyIDFromTagID extracts the key id embedded in a tag id: the short key id
// of a version 1 id, the fingerprint of a version 2 id.
func KeyIDFromTagID(id string) (string, bool) {
	switch {
	case IDPattern.MatchString(id):
		return id[4:16], true
	case IDPatternV2.MatchString(id):
		return id[5:37], true
	}
	return "", false
}

// Validate checks the structural rules of a payload.
func (p *Payload) Validate() error {
	switch p.V {
	case Version1:
		if !IDPattern.MatchString(p.ID) {
			return fmt.Errorf("%w: invalid version 1 id %q", ErrMalformed, p.ID)
		}
		if len(p.Users) > 0 || len(p.Exe) > 0 || len(p.Launch) > 0 || len(p.Modes) > 0 || p.Listen != "" || p.Config != "" || p.Identity != "" || len(p.Identities) > 0 || len(p.Repos) > 0 || len(p.Requesters) > 0 || len(p.Links) > 0 || p.ToolScope != nil || p.Status != nil {
			return fmt.Errorf("%w: bindings, links and a status claim need format version 2", ErrMalformed)
		}
	case Version:
		if !IDPatternV2.MatchString(p.ID) {
			return fmt.Errorf("%w: invalid id %q", ErrMalformed, p.ID)
		}
	default:
		return fmt.Errorf("%w: unsupported version %d", ErrMalformed, p.V)
	}
	if kid, _ := KeyIDFromTagID(p.ID); kid != p.KID {
		return fmt.Errorf("%w: id does not match kid", ErrMalformed)
	}
	if err := checkText("owner", p.Owner, 1, maxOwner); err != nil {
		return err
	}
	if err := checkText("agent", p.Agent, 1, maxAgent); err != nil {
		return err
	}
	if err := checkText("kind", p.Kind, 0, maxKind); err != nil {
		return err
	}
	if err := checkText("purpose", p.Purpose, 0, maxPurpose); err != nil {
		return err
	}
	if p.IssuedAt <= 0 || p.ExpiresAt <= p.IssuedAt {
		return fmt.Errorf("%w: invalid iat/exp", ErrMalformed)
	}
	if len(p.Hosts) > maxHosts {
		return fmt.Errorf("%w: too many hosts", ErrMalformed)
	}
	for _, h := range p.Hosts {
		if err := checkText("hosts entry", h, 1, maxHost); err != nil {
			return err
		}
	}
	if err := checkBindings("users", p.Users, bindingPattern, maxBindings); err != nil {
		return err
	}
	if err := checkBindings("exe", p.Exe, bindingPattern, maxBindings); err != nil {
		return err
	}
	for _, e := range p.Exe {
		if v, ok := strings.CutPrefix(e, "sha256:"); ok && !isHex(v, 64) {
			return fmt.Errorf("%w: exe entry %q: sha256 needs 64 lowercase hex characters", ErrMalformed, e)
		}
	}
	if err := checkBindings("launch", p.Launch, launchPattern, maxLaunch); err != nil {
		return err
	}
	if err := checkModes(p.Modes); err != nil {
		return err
	}
	if p.Listen != "" && p.Listen != ListenLoopback && p.Listen != ListenAny {
		return fmt.Errorf("%w: listen entry %q is not %q or %q", ErrMalformed, p.Listen, ListenLoopback, ListenAny)
	}
	if p.Config != "" && p.Config != ConfigApproved {
		return fmt.Errorf("%w: config entry %q is not %q", ErrMalformed, p.Config, ConfigApproved)
	}
	if err := checkIdentity(p.Identity, p.Links); err != nil {
		return err
	}
	if err := p.checkCloud(); err != nil {
		return err
	}
	if len(p.Links) > maxLinks {
		return fmt.Errorf("%w: too many links", ErrMalformed)
	}
	for k, v := range p.Links {
		if !linkKeyPattern.MatchString(k) {
			return fmt.Errorf("%w: invalid link name %q", ErrMalformed, k)
		}
		if err := checkText("link "+k, v, 1, maxLinkVal); err != nil {
			return err
		}
	}
	if err := p.ToolScope.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := p.Status.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return nil
}

// ConfigApproved is the only value of the config claim: the agent's
// configuration (hooks, MCP servers, skills and rules files) must be approved
// by a trusted allow-list before 'run', 'wrap' or 'attach' starts or tags it.
// Like a modes entry an unknown value is an error, because a verifier that
// ignored one would loosen the tag.
const ConfigApproved = "approved"

// Values of the listen binding. Like a modes entry an unknown value is an
// error, because a verifier that ignored one would loosen the tag.
const (
	// ListenLoopback: the process may listen only on loopback addresses
	// (127.0.0.0/8, ::1).
	ListenLoopback = "loopback"
	// ListenAny: the owner allows the process to listen on any address.
	ListenAny = "any"
)

// checkModes validates the modes binding: permission modes the agent may run
// in, each one of catalog.Modes, without repeats. Unlike the other bindings
// an unknown entry is an error, because ignoring one would loosen the tag:
// a verifier that does not know a mode cannot tell what it allows.
func checkModes(modes []string) error {
	if len(modes) > maxModes {
		return fmt.Errorf("%w: too many modes entries", ErrMalformed)
	}
	seen := map[string]bool{}
	for _, m := range modes {
		if catalog.ModeRank(m) < 0 {
			return fmt.Errorf("%w: modes entry %q is not one of %s", ErrMalformed, m, strings.Join(catalog.Modes, ", "))
		}
		if seen[m] {
			return fmt.Errorf("%w: modes entry %q is listed twice", ErrMalformed, m)
		}
		seen[m] = true
	}
	return nil
}

// checkIdentity validates the identity binding. An unknown value is an error,
// as with modes, because a verifier that ignored one would let an agent start
// without the proof the owner asked for; and the binding needs a link to
// compare the token with.
func checkIdentity(identity string, links map[string]string) error {
	switch identity {
	case "":
		return nil
	case IdentityRequired:
		if links["spiffe_id"] == "" && links["entra_agent_id"] == "" {
			return fmt.Errorf("%w: identity %q needs a spiffe_id or entra_agent_id link to compare the token with", ErrMalformed, identity)
		}
		return nil
	}
	return fmt.Errorf("%w: identity %q is not %q", ErrMalformed, identity, IdentityRequired)
}

// checkBindings validates a binding list. Entries of a kind a verifier does
// not know are syntactically fine but never match, so an unknown kind can
// only make a tag stricter, never looser.
func checkBindings(name string, entries []string, pattern *regexp.Regexp, limit int) error {
	if len(entries) > limit {
		return fmt.Errorf("%w: too many %s entries", ErrMalformed, name)
	}
	for _, e := range entries {
		if err := checkText(name+" entry", e, 1, maxBinding); err != nil {
			return err
		}
		if !pattern.MatchString(e) {
			return fmt.Errorf("%w: invalid %s entry %q", ErrMalformed, name, e)
		}
	}
	return nil
}

func checkText(name, s string, minLen, maxLen int) error {
	n := len([]rune(s))
	if n < minLen || n > maxLen {
		return fmt.Errorf("%w: %s must be %d-%d characters", ErrMalformed, name, minLen, maxLen)
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return fmt.Errorf("%w: %s contains a control character", ErrMalformed, name)
		}
	}
	return nil
}

// Sign validates the payload and returns the serialized, signed tag: a
// compact JWS for version 2, the legacy "agt1" form for version 1.
func Sign(priv ed25519.PrivateKey, p Payload) (string, error) {
	pub := priv.Public().(ed25519.PublicKey)
	want := Fingerprint(pub)
	if p.V == Version1 {
		want = KeyID(pub)
	}
	if p.KID != want {
		return "", errors.New("payload kid does not match signing key")
	}
	if err := p.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	if p.V == Version1 {
		return seal(TokenPrefix, tagDomain, priv, raw), nil
	}
	return sealJWS(TagType, priv, raw)
}

func seal(prefix, domain string, priv ed25519.PrivateKey, raw []byte) string {
	sig := ed25519.Sign(priv, append([]byte(domain), raw...))
	return prefix + "." + b64.EncodeToString(raw) + "." + b64.EncodeToString(sig)
}

// open splits a version 1 token into its payload bytes and signature.
func open(prefix, token string) (raw, sig []byte, err error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[0] != prefix {
		return nil, nil, fmt.Errorf("%w: expected %s.<payload>.<signature>", ErrMalformed, prefix)
	}
	if raw, err = b64.DecodeString(parts[1]); err != nil {
		return nil, nil, fmt.Errorf("%w: payload encoding", ErrMalformed)
	}
	if sig, err = b64.DecodeString(parts[2]); err != nil || len(sig) != ed25519.SignatureSize {
		return nil, nil, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	return raw, sig, nil
}

// IsToken reports whether s looks like a serialized tag of either format
// (as opposed to a tag id or a file path).
func IsToken(s string) bool {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, TokenPrefix+".") {
		return true
	}
	return strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2 && !strings.ContainsAny(s, `/\ `)
}

// Parse decodes a serialized tag of either format without checking its
// signature.
func Parse(token string) (*Tag, error) {
	token = strings.TrimSpace(token)
	if strings.HasPrefix(token, TokenPrefix+".") {
		raw, sig, err := open(TokenPrefix, token)
		if err != nil {
			return nil, err
		}
		p, err := decodePayload(raw, Version1)
		if err != nil {
			return nil, err
		}
		return &Tag{Payload: p, Token: token, signed: append([]byte(tagDomain), raw...), sig: sig}, nil
	}
	j, err := openJWS(TagType, token, ErrMalformed)
	if err != nil {
		return nil, err
	}
	p, err := decodePayload(j.raw, Version)
	if err != nil {
		return nil, err
	}
	if p.KID != j.kid {
		return nil, fmt.Errorf("%w: header kid does not match payload kid", ErrMalformed)
	}
	return &Tag{Payload: p, Token: token, signed: j.signed, sig: j.sig}, nil
}

// decodePayload decodes and validates a payload that must carry version v.
// Version 1 verifiers ignore members they do not know, so the version 2
// binding members are dropped from a version 1 payload rather than enforced.
func decodePayload(raw []byte, v int) (Payload, error) {
	var p Payload
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("%w: payload is not valid JSON", ErrMalformed)
	}
	if p.V != v {
		return p, fmt.Errorf("%w: this serialization must carry version %d, not %d", ErrMalformed, v, p.V)
	}
	if v == Version1 {
		p.Users, p.Exe, p.Launch, p.Modes, p.Listen, p.Config, p.Identity, p.Links, p.ToolScope, p.Status = nil, nil, nil, nil, "", "", "", nil, nil, nil
		p.Identities, p.Repos, p.Requesters = nil, nil, nil
	}
	if err := p.Validate(); err != nil {
		return p, err
	}
	return p, nil
}

// RevocationChecker reports whether a tag id is revoked.
type RevocationChecker interface {
	IsRevoked(id string) bool
}

// VerifyOptions controls Verify. The zero value of Now means time.Now().
type VerifyOptions struct {
	Now time.Time
	// Host is this machine's name. A tag with a hosts constraint is refused
	// when Host is empty or not allowed.
	Host string
	// AnyHost skips the hosts constraint: the caller is not the machine the
	// agent runs on, such as the owner who signs a delegation receipt.
	AnyHost bool
	// Revocations, when non-nil, is consulted after the signature checks.
	Revocations RevocationChecker
	// MinVersion refuses tags of an older format version (0 accepts all).
	MinVersion int
	// Statuses, when non-nil, is consulted for a tag with a status claim. A
	// list that says the tag is not valid refuses it as revoked; a list that
	// cannot answer (expired, too short) refuses it with ErrStatusBad; no list
	// at all says nothing, and the tag is judged by the revocation lists.
	Statuses statuslist.Source
}

// Verify parses a tag and checks, in order: format, signing key trust,
// signature, format version, validity window, host constraint and
// revocation. Users, executables and launch modes are bindings the caller
// checks against the facts of a launch (package binding).
func Verify(token string, trust TrustSet, opts VerifyOptions) (*Tag, error) {
	t, err := Parse(token)
	if err != nil {
		return nil, err
	}
	pub, ok := trust.Lookup(t.KID)
	if !ok {
		return t, fmt.Errorf("%w: %s", ErrUntrustedKey, t.KID)
	}
	if !ed25519.Verify(pub, t.signed, t.sig) {
		return t, ErrBadSignature
	}
	if t.V < opts.MinVersion {
		return t, fmt.Errorf("%w: version %d, policy requires %d", ErrOldVersion, t.V, opts.MinVersion)
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	if now.Unix() >= t.ExpiresAt {
		return t, fmt.Errorf("%w at %s", ErrExpired, t.Expires().Format(time.RFC3339))
	}
	if now.Add(maxClockSkew).Unix() < t.IssuedAt {
		return t, fmt.Errorf("%w (issued %s)", ErrNotYetValid, t.Issued().Format(time.RFC3339))
	}
	if len(t.Hosts) > 0 && !opts.AnyHost && (opts.Host == "" || !HostAllowed(t.Hosts, opts.Host)) {
		return t, fmt.Errorf("%w: %q", ErrHostNotAllow, opts.Host)
	}
	if opts.Revocations != nil && opts.Revocations.IsRevoked(t.ID) {
		return t, fmt.Errorf("%w: %s", ErrRevoked, t.ID)
	}
	if err := checkStatus(t, opts.Statuses, now); err != nil {
		return t, err
	}
	return t, nil
}

// CheckSignature reports whether the tag's signing key is in trust and the
// signature verifies, and nothing else: no validity window, host, revocation
// or status. The hook uses it to read the scope of a tag that is already
// running; Verify is for deciding whether a tag may start.
func (t *Tag) CheckSignature(trust TrustSet) error {
	pub, ok := trust.Lookup(t.KID)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUntrustedKey, t.KID)
	}
	if !ed25519.Verify(pub, t.signed, t.sig) {
		return ErrBadSignature
	}
	return nil
}

// checkStatus asks the status lists about a tag with a status claim.
func checkStatus(t *Tag, src statuslist.Source, now time.Time) error {
	ref := t.StatusRef()
	if ref == nil || src == nil {
		return nil
	}
	res, err := src.Lookup(t.KID, *ref, now)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrStatusBad, err)
	}
	if res.Found && res.Value != statuslist.Valid {
		return fmt.Errorf("%w: %s (the status list %s says %s at index %d)", ErrRevoked, t.ID, ref.URI, statuslist.Name(res.Value), ref.Idx)
	}
	return nil
}

// CheckStatus checks a parsed tag against status lists alone: nil when the tag
// has no status claim or no list knows it, ErrRevoked when a list says it is
// not valid.
func CheckStatus(t *Tag, src statuslist.Source, now time.Time) error {
	return checkStatus(t, src, now)
}

// HostAllowed matches host against the allowed list, case-insensitively.
// An entry is either an exact host name or "*.suffix" which matches any
// subdomain of suffix.
func HostAllowed(allowed []string, host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimSuffix(a, "."))
		if a == host {
			return true
		}
		if strings.HasPrefix(a, "*.") && strings.HasSuffix(host, a[1:]) {
			return true
		}
	}
	return false
}
