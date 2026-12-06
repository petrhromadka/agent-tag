package tag

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Registry documents (spec sections 10 and 11). Both are compact JWS signed
// like tags; the "typ" header keeps them from being accepted as each other or
// as a tag.
const (
	// IndexType is the "typ" of a registry index, signed by an owner key.
	IndexType = "agent-tag-index+jwt"
	// BundleType is the "typ" of an org trust bundle, signed by an org key.
	BundleType = "agent-tag-bundle+jwt"
	// RegistryVersion is the payload version of indexes and bundles.
	RegistryVersion = 1

	// MaxFileSize is the largest file an index may list.
	MaxFileSize = 1 << 20

	maxFiles          = 10000
	maxPath           = 255
	maxLauncherHashes = 256
	maxOwners         = 1000
	maxRegistries     = 256
	maxSource         = 2048
	maxOrgName        = 200
)

// ErrRegistryBad reports a malformed or unverifiable index or bundle.
var ErrRegistryBad = errors.New("registry document invalid")

var pathSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// File is one file of a registry, as listed in its index.
type File struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// Validity holds the members indexes and bundles share: a sequence number
// that grows with every publication, when the document was signed, when it
// expires, and when the next one is expected.
type Validity struct {
	Seq        int64 `json:"seq"`
	IssuedAt   int64 `json:"iat"`
	ExpiresAt  int64 `json:"exp"`
	NextUpdate int64 `json:"next_update"`
}

func (v Validity) check() error {
	switch {
	case v.Seq < 1:
		return fmt.Errorf("%w: seq must be at least 1", ErrRegistryBad)
	case v.IssuedAt <= 0 || v.ExpiresAt <= v.IssuedAt:
		return fmt.Errorf("%w: invalid iat/exp", ErrRegistryBad)
	case v.NextUpdate < v.IssuedAt || v.NextUpdate > v.ExpiresAt:
		return fmt.Errorf("%w: next_update must lie between iat and exp", ErrRegistryBad)
	}
	return nil
}

// Index is the signed content of a registry index: the files of one owner's
// registry with their sizes and SHA-256, and launcher builds the owner vouches
// for.
type Index struct {
	V   int    `json:"v"`
	KID string `json:"kid"`
	Validity
	Files          []File   `json:"files"`
	LauncherHashes []string `json:"launcher_hashes,omitempty"`
}

// File returns the entry for path, if the index lists it.
func (x *Index) File(path string) (File, bool) {
	for _, f := range x.Files {
		if f.Path == path {
			return f, true
		}
	}
	return File{}, false
}

func (x *Index) validate() error {
	if x.V != RegistryVersion {
		return fmt.Errorf("%w: unsupported index version %d", ErrRegistryBad, x.V)
	}
	if !isHex(x.KID, 2*fingerprintBytes) {
		return fmt.Errorf("%w: kid must be a 32 hex character fingerprint", ErrRegistryBad)
	}
	if err := x.check(); err != nil {
		return err
	}
	if len(x.Files) > maxFiles {
		return fmt.Errorf("%w: more than %d files", ErrRegistryBad, maxFiles)
	}
	seen := map[string]bool{}
	for _, f := range x.Files {
		if err := CheckPath(f.Path); err != nil {
			return err
		}
		if seen[f.Path] {
			return fmt.Errorf("%w: file %q listed twice", ErrRegistryBad, f.Path)
		}
		seen[f.Path] = true
		if f.Size < 0 || f.Size > MaxFileSize {
			return fmt.Errorf("%w: file %q: size must be 0-%d bytes", ErrRegistryBad, f.Path, MaxFileSize)
		}
		if !isHex(f.SHA256, 64) {
			return fmt.Errorf("%w: file %q: sha256 needs 64 lowercase hex characters", ErrRegistryBad, f.Path)
		}
	}
	if len(x.LauncherHashes) > maxLauncherHashes {
		return fmt.Errorf("%w: more than %d launcher hashes", ErrRegistryBad, maxLauncherHashes)
	}
	for _, h := range x.LauncherHashes {
		if !isHex(h, 64) {
			return fmt.Errorf("%w: launcher hash %q is not 64 lowercase hex characters", ErrRegistryBad, h)
		}
	}
	return nil
}

// CheckPath validates a registry file path: segments of letters, digits,
// ".", "_" and "-" that do not start with a dot, joined by "/". Such a path
// can never leave the registry directory.
func CheckPath(p string) error {
	if p == "" || len(p) > maxPath {
		return fmt.Errorf("%w: file path must be 1-%d characters", ErrRegistryBad, maxPath)
	}
	for _, seg := range strings.Split(p, "/") {
		if !pathSegment.MatchString(seg) {
			return fmt.Errorf("%w: invalid file path %q", ErrRegistryBad, p)
		}
	}
	return nil
}

// SignIndex validates an index and signs it with the owner key. It sets V and
// KID and sorts the files by path.
func SignIndex(priv ed25519.PrivateKey, x Index) (string, error) {
	x.V, x.KID = RegistryVersion, Fingerprint(priv.Public().(ed25519.PublicKey))
	x.Files = append([]File(nil), x.Files...)
	sort.Slice(x.Files, func(i, j int) bool { return x.Files[i].Path < x.Files[j].Path })
	if x.Files == nil {
		x.Files = []File{}
	}
	if err := x.validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(x)
	if err != nil {
		return "", err
	}
	return sealJWS(IndexType, priv, raw)
}

// ParseIndex decodes a registry index and verifies its signature with the
// trusted key named by its kid. A signer that is not in trust yields an error
// wrapping ErrUntrustedKey. Expiry is the caller's decision.
func ParseIndex(token string, trust TrustSet) (*Index, error) {
	var x Index
	if err := openDocument(IndexType, token, trust, &x, func() (string, error) { return x.KID, x.validate() }); err != nil {
		return nil, err
	}
	return &x, nil
}

// JWK is an Ed25519 public key as a JSON Web Key (RFC 8037).
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	KID string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
}

// PublicJWK returns the JWK form of a public key, with its fingerprint as kid.
func PublicJWK(pub ed25519.PublicKey) JWK {
	return JWK{Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(pub), KID: Fingerprint(pub), Alg: jwsAlg, Use: "sig"}
}

// ParsePublicJWK decodes one JWK. It accepts only Ed25519 public keys and
// refuses a JWK that carries a private key ("d"), so a private key can never
// be accepted, or passed on, as public material.
func ParsePublicJWK(raw []byte) (ed25519.PublicKey, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, fmt.Errorf("%w: JWK is not a JSON object", ErrRegistryBad)
	}
	if _, ok := members["d"]; ok {
		return nil, fmt.Errorf("%w: JWK contains a private key", ErrRegistryBad)
	}
	var k JWK
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, fmt.Errorf("%w: JWK members", ErrRegistryBad)
	}
	if k.Kty != "OKP" || k.Crv != "Ed25519" {
		return nil, fmt.Errorf("%w: JWK is not an Ed25519 key", ErrRegistryBad)
	}
	x, err := b64.DecodeString(k.X)
	if err != nil || len(x) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("%w: JWK x must be a 32 byte base64url key", ErrRegistryBad)
	}
	pub := ed25519.PublicKey(x)
	if k.KID != "" && k.KID != Fingerprint(pub) {
		return nil, fmt.Errorf("%w: JWK kid %q is not the key's fingerprint", ErrRegistryBad, k.KID)
	}
	return pub, nil
}

// EncodeJWKSet renders public keys as a JWK Set (RFC 7517 section 5).
func EncodeJWKSet(pubs ...ed25519.PublicKey) ([]byte, error) {
	set := struct {
		Keys []JWK `json:"keys"`
	}{Keys: []JWK{}}
	for _, p := range pubs {
		set.Keys = append(set.Keys, PublicJWK(p))
	}
	data, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ParseJWKSet decodes a JWK Set of Ed25519 public keys.
func ParseJWKSet(data []byte) ([]ed25519.PublicKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, fmt.Errorf("%w: not a JWK Set", ErrRegistryBad)
	}
	out := make([]ed25519.PublicKey, 0, len(set.Keys))
	for _, raw := range set.Keys {
		pub, err := ParsePublicJWK(raw)
		if err != nil {
			return nil, err
		}
		out = append(out, pub)
	}
	return out, nil
}

// Bundle is the signed content of an org trust bundle: the owner keys an
// organisation trusts and the registries to pull their material from.
type Bundle struct {
	V   int    `json:"v"`
	KID string `json:"kid"`
	Validity
	Name   string `json:"name,omitempty"`
	Owners []JWK  `json:"owners"`
	// Approvers are the approver keys an organisation trusts: the people
	// whose approvals (docs/approvals.md) count. They are a separate list
	// from Owners, and a key in one list is not trusted as the other kind.
	Approvers  []JWK    `json:"approvers,omitempty"`
	Registries []string `json:"registries,omitempty"`

	keys      []ed25519.PublicKey
	approvers []ed25519.PublicKey
}

// OwnerKeys returns the owner public keys of a bundle from ParseBundle or
// SignBundle.
func (b *Bundle) OwnerKeys() []ed25519.PublicKey { return b.keys }

// ApproverKeys returns the approver public keys of a bundle from ParseBundle
// or SignBundleWithApprovers.
func (b *Bundle) ApproverKeys() []ed25519.PublicKey { return b.approvers }

func (b *Bundle) validate(owners, approvers []json.RawMessage) error {
	if b.V != RegistryVersion {
		return fmt.Errorf("%w: unsupported bundle version %d", ErrRegistryBad, b.V)
	}
	if !isHex(b.KID, 2*fingerprintBytes) {
		return fmt.Errorf("%w: kid must be a 32 hex character fingerprint", ErrRegistryBad)
	}
	if err := b.check(); err != nil {
		return err
	}
	if b.Name != "" {
		if err := checkRegistryText("name", b.Name, maxOrgName); err != nil {
			return err
		}
	}
	if len(owners) > maxOwners {
		return fmt.Errorf("%w: more than %d owners", ErrRegistryBad, maxOwners)
	}
	b.keys = b.keys[:0]
	seen := map[string]bool{}
	for _, raw := range owners {
		pub, err := ParsePublicJWK(raw)
		if err != nil {
			return err
		}
		if fp := Fingerprint(pub); !seen[fp] {
			seen[fp] = true
			b.keys = append(b.keys, pub)
		}
	}
	if len(approvers) > maxOwners {
		return fmt.Errorf("%w: more than %d approvers", ErrRegistryBad, maxOwners)
	}
	b.approvers = b.approvers[:0]
	seen = map[string]bool{}
	for _, raw := range approvers {
		pub, err := ParsePublicJWK(raw)
		if err != nil {
			return err
		}
		if fp := Fingerprint(pub); !seen[fp] {
			seen[fp] = true
			b.approvers = append(b.approvers, pub)
		}
	}
	if len(b.Registries) > maxRegistries {
		return fmt.Errorf("%w: more than %d registries", ErrRegistryBad, maxRegistries)
	}
	for _, r := range b.Registries {
		if err := checkRegistryText("registries entry", r, maxSource); err != nil {
			return err
		}
	}
	return nil
}

// checkRegistryText applies the text rules of tags (length, no control
// characters) and reports a violation as a registry error.
func checkRegistryText(name, s string, limit int) error {
	if err := checkText(name, s, 1, limit); err != nil {
		return fmt.Errorf("%w%s", ErrRegistryBad, strings.TrimPrefix(err.Error(), ErrMalformed.Error()))
	}
	return nil
}

// SignBundle signs an org trust bundle for the given owner keys. It sets V,
// KID and Owners.
func SignBundle(priv ed25519.PrivateKey, b Bundle, owners []ed25519.PublicKey) (string, error) {
	return SignBundleWithApprovers(priv, b, owners, nil)
}

// SignBundleWithApprovers is SignBundle for a bundle that also lists approver
// keys. It sets Approvers as well.
func SignBundleWithApprovers(priv ed25519.PrivateKey, b Bundle, owners, approvers []ed25519.PublicKey) (string, error) {
	b.V, b.KID = RegistryVersion, Fingerprint(priv.Public().(ed25519.PublicKey))
	var ownerRaws, approverRaws []json.RawMessage
	var err error
	if b.Owners, ownerRaws, err = jwkList(owners); err != nil {
		return "", err
	}
	if b.Approvers, approverRaws, err = jwkList(approvers); err != nil {
		return "", err
	}
	if len(b.Approvers) == 0 {
		b.Approvers = nil
	}
	if err := b.validate(ownerRaws, approverRaws); err != nil {
		return "", err
	}
	raw, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return sealJWS(BundleType, priv, raw)
}

// jwkList returns the JWKs of public keys, and the same as raw JSON for
// validation.
func jwkList(keys []ed25519.PublicKey) ([]JWK, []json.RawMessage, error) {
	jwks := make([]JWK, 0, len(keys))
	raws := make([]json.RawMessage, 0, len(keys))
	for _, k := range keys {
		j := PublicJWK(k)
		jwks = append(jwks, j)
		raw, err := json.Marshal(j)
		if err != nil {
			return nil, nil, err
		}
		raws = append(raws, raw)
	}
	return jwks, raws, nil
}

// ParseBundle decodes an org trust bundle and verifies its signature with the
// org key named by its kid. A signer that is not in orgs yields an error
// wrapping ErrUntrustedKey. Expiry is the caller's decision.
func ParseBundle(token string, orgs TrustSet) (*Bundle, error) {
	var wire struct {
		Bundle
		Owners    []json.RawMessage `json:"owners"`
		Approvers []json.RawMessage `json:"approvers"`
	}
	b := &wire.Bundle
	err := openDocument(BundleType, token, orgs, &wire, func() (string, error) {
		return b.KID, b.validate(wire.Owners, wire.Approvers)
	})
	if err != nil {
		return nil, err
	}
	b.Owners = make([]JWK, 0, len(b.keys))
	for _, k := range b.keys {
		b.Owners = append(b.Owners, PublicJWK(k))
	}
	for _, k := range b.approvers {
		b.Approvers = append(b.Approvers, PublicJWK(k))
	}
	return b, nil
}

// openDocument decodes a registry JWS of the given type into v, runs check
// (which returns the payload kid and a structural error), and verifies the
// signature with the trusted key of that kid.
func openDocument(typ, token string, trust TrustSet, v any, check func() (string, error)) error {
	j, err := openJWS(typ, token, ErrRegistryBad)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(j.raw, v); err != nil {
		return fmt.Errorf("%w: payload is not valid JSON", ErrRegistryBad)
	}
	kid, err := check()
	if err != nil {
		return err
	}
	if kid != j.kid {
		return fmt.Errorf("%w: header kid does not match payload kid", ErrRegistryBad)
	}
	pub, ok := trust.Lookup(kid)
	if !ok {
		return fmt.Errorf("%w: %s", ErrUntrustedKey, kid)
	}
	if !ed25519.Verify(pub, j.signed, j.sig) {
		return fmt.Errorf("%w: %w", ErrRegistryBad, ErrBadSignature)
	}
	return nil
}

// PeekJWS returns the "typ" and "kid" header members of a compact JWS without
// verifying anything, so a fetched document can be routed to the right parser.
func PeekJWS(token string) (typ, kid string, err error) {
	h, _, ok := strings.Cut(strings.TrimSpace(token), ".")
	if !ok {
		return "", "", fmt.Errorf("%w: not a JWS", ErrMalformed)
	}
	raw, err := b64.DecodeString(h)
	if err != nil {
		return "", "", fmt.Errorf("%w: header encoding", ErrMalformed)
	}
	var hdr jwsHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return "", "", fmt.Errorf("%w: header is not a JSON object", ErrMalformed)
	}
	return hdr.Typ, hdr.Kid, nil
}

// VerifySignature reports whether the tag's signature verifies with pub,
// without any of the other checks of Verify.
func (t *Tag) VerifySignature(pub ed25519.PublicKey) bool {
	return ed25519.Verify(pub, t.signed, t.sig)
}
