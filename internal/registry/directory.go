package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// The key directory (spec section 15) publishes the keys that certify launch
// keys, in the form of a Web Bot Auth key directory
// (draft-ietf-webbotauth-httpsig-protocol-01, section 5.5): a JWK Set served
// at /.well-known/http-message-signatures-directory with the media type
// application/http-message-signatures-directory+json. It is a convenience
// next to the signed index, not part of it: the index is how 'pull' verifies
// a registry, and the directory is how a gateway or a Web Bot Auth verifier
// that knows only a URL finds the keys.
const (
	DirectoryPath      = ".well-known/http-message-signatures-directory"
	DirectoryHeaders   = DirectoryPath + ".headers"
	DirectoryMediaType = "application/http-message-signatures-directory+json"
	// SigAgentCardPath is where publish places a Signature Agent Card (spec section 15.8), next to
	// the key directory, and SigAgentCardHeaders the header that goes with it. A card is served
	// as plain JSON: the CIMD draft asks for a 200 response that is JSON, and the registry draft
	// defines no media type of its own for it.
	SigAgentCardPath    = ".well-known/signature-agent-card"
	SigAgentCardHeaders = SigAgentCardPath + ".headers"
	SigAgentMediaType   = "application/json"
	// DirectoryTag is the `tag` parameter of the directory's possession
	// signature, as Web Bot Auth appendix B requires.
	DirectoryTag = "http-message-signatures-directory"
)

// Roles of the keys in a directory.
const (
	RoleOwner  = "owner"  // the owner key: signs tags, delegations and, in personal mode, launch certificates
	RoleDevice = "device" // a device key under a delegation: signs launch certificates
)

// DirKey is one key of a directory.
type DirKey struct {
	Key  ed25519.PublicKey
	Role string
	// Delegation, NotBefore and Expires describe a device key: the
	// delegation that authorizes it and its validity (Unix seconds). The
	// owner key has none.
	Delegation string
	NotBefore  int64
	Expires    int64
}

// dirJWK is the JWK of a directory entry. kid is the RFC 7638 thumbprint,
// which Web Bot Auth requires of a directory at the well-known URI; the
// agent-tag members carry the fingerprint the launch certificates name.
type dirJWK struct {
	Kty        string `json:"kty"`
	Crv        string `json:"crv"`
	X          string `json:"x"`
	KID        string `json:"kid"`
	Use        string `json:"use"`
	Alg        string `json:"alg"`
	NBF        int64  `json:"nbf,omitempty"`
	EXP        int64  `json:"exp,omitempty"`
	TagKID     string `json:"agent_tag_kid"`
	TagRole    string `json:"agent_tag_role"`
	Delegation string `json:"agent_tag_delegation,omitempty"`
}

var b64 = base64.RawURLEncoding

// thumbprint is the RFC 7638 SHA-256 thumbprint of an Ed25519 key.
func thumbprint(pub ed25519.PublicKey) string {
	in := `{"crv":"Ed25519","kty":"OKP","x":"` + b64.EncodeToString(pub) + `"}`
	sum := sha256.Sum256([]byte(in))
	return b64.EncodeToString(sum[:])
}

// Thumbprint returns the JWK thumbprint of an Ed25519 public key: the `kid`
// of its directory entry and the `keyid` of signatures made with it.
func Thumbprint(pub ed25519.PublicKey) string { return thumbprint(pub) }

// BuildDirectory returns the directory document for keys: the owner key
// first, then the device keys ordered by delegation id. Entries with the same
// key are merged into the first. The document is one line of JSON and a
// newline.
func BuildDirectory(keys []DirKey) ([]byte, error) {
	sorted := append([]DirKey(nil), keys...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Role != sorted[j].Role {
			return sorted[i].Role == RoleOwner
		}
		return sorted[i].Delegation < sorted[j].Delegation
	})
	set := struct {
		Keys []dirJWK `json:"keys"`
	}{Keys: []dirJWK{}}
	seen := map[string]bool{}
	for _, k := range sorted {
		if len(k.Key) != ed25519.PublicKeySize {
			return nil, errors.New("directory key is not an Ed25519 public key")
		}
		if k.Role != RoleOwner && k.Role != RoleDevice {
			return nil, fmt.Errorf("directory key role %q", k.Role)
		}
		tp := thumbprint(k.Key)
		if seen[tp] {
			continue
		}
		seen[tp] = true
		set.Keys = append(set.Keys, dirJWK{
			Kty: "OKP", Crv: "Ed25519", X: b64.EncodeToString(k.Key), KID: tp, Use: "sig", Alg: "EdDSA",
			NBF: k.NotBefore, EXP: k.Expires, TagKID: tag.Fingerprint(k.Key), TagRole: k.Role, Delegation: k.Delegation,
		})
	}
	data, err := json.Marshal(set)
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// ParseDirectory reads a directory document the way a verifier should: a JWK
// Set of Ed25519 public keys whose `kid` is the thumbprint of the key, no
// private members, and, for entries that carry validity, nbf before exp. It
// returns the keys that are valid at now (an entry outside its window is
// dropped, not an error: rotation lists keys before and after their use).
func ParseDirectory(data []byte, now time.Time) ([]DirKey, error) {
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil || set.Keys == nil {
		return nil, fmt.Errorf("%w: not a JWK Set", tag.ErrRegistryBad)
	}
	var out []DirKey
	for i, raw := range set.Keys {
		var members map[string]json.RawMessage
		if err := json.Unmarshal(raw, &members); err != nil {
			return nil, fmt.Errorf("%w: key %d is not a JSON object", tag.ErrRegistryBad, i)
		}
		if _, private := members["d"]; private {
			return nil, fmt.Errorf("%w: key %d contains a private key", tag.ErrRegistryBad, i)
		}
		var k dirJWK
		if err := json.Unmarshal(raw, &k); err != nil {
			return nil, fmt.Errorf("%w: key %d members", tag.ErrRegistryBad, i)
		}
		x, err := b64.DecodeString(k.X)
		if k.Kty != "OKP" || k.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%w: key %d is not an Ed25519 public key (kty OKP, crv Ed25519, x of 32 bytes)", tag.ErrRegistryBad, i)
		}
		pub := ed25519.PublicKey(x)
		if k.KID != "" && k.KID != thumbprint(pub) {
			return nil, fmt.Errorf("%w: key %d: kid %q is not the key's thumbprint %s", tag.ErrRegistryBad, i, k.KID, thumbprint(pub))
		}
		if k.NBF != 0 && k.EXP != 0 && k.EXP <= k.NBF {
			return nil, fmt.Errorf("%w: key %d: exp is not after nbf", tag.ErrRegistryBad, i)
		}
		if (k.NBF != 0 && now.Unix() < k.NBF) || (k.EXP != 0 && now.Unix() >= k.EXP) {
			continue
		}
		role := k.TagRole
		if role == "" {
			role = RoleDevice // a key without agent-tag members came from another publisher
		}
		out = append(out, DirKey{Key: pub, Role: role, Delegation: k.Delegation, NotBefore: k.NBF, Expires: k.EXP})
	}
	return out, nil
}

// DirectoryProof is the static possession proof of a directory: the headers
// a server sends with the document (Web Bot Auth appendix B). It is signed
// by the owner key only; device keys are not here to sign.
type DirectoryProof struct {
	ContentType    string
	ContentDigest  string
	SignatureInput string
	Signature      string
	Created        int64
	Expires        int64
}

// ContentDigest returns the RFC 9530 Content-Digest field value of body.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// proofParams is the signature parameter list of the possession proof.
func proofParams(created, expires int64, keyid string) string {
	return fmt.Sprintf(`("@authority";req "content-digest");created=%d;expires=%d;keyid="%s";alg="ed25519";tag="%s"`,
		created, expires, keyid, DirectoryTag)
}

var proofParamsRe = regexp.MustCompile(`^\("@authority";req "content-digest"\);created=(\d+);expires=(\d+);keyid="([A-Za-z0-9_-]+)";alg="ed25519";tag="` + DirectoryTag + `"$`)

// proofBase is the RFC 9421 signature base of the possession proof.
func proofBase(authority, digest, params string) string {
	return `"@authority";req: ` + authority + "\n" +
		`"content-digest": ` + digest + "\n" +
		`"@signature-params": ` + params
}

// SignDirectory signs a directory body for the authority (host, and port when
// it is not the default) it will be served from, with the owner key. The
// result is valid from created for ttl.
func SignDirectory(priv ed25519.PrivateKey, body []byte, authority string, created time.Time, ttl time.Duration) (*DirectoryProof, error) {
	if authority == "" || strings.ContainsAny(authority, "/ \t\n@") || authority != strings.ToLower(authority) {
		return nil, fmt.Errorf("authority %q: want a lowercase host name with an optional port, e.g. agents.example.com", authority)
	}
	if ttl <= 0 {
		return nil, errors.New("proof lifetime must be positive")
	}
	pub := priv.Public().(ed25519.PublicKey)
	p := &DirectoryProof{
		ContentType: DirectoryMediaType, ContentDigest: ContentDigest(body),
		Created: created.Unix(), Expires: created.Add(ttl).Unix(),
	}
	params := proofParams(p.Created, p.Expires, thumbprint(pub))
	sig := ed25519.Sign(priv, []byte(proofBase(authority, p.ContentDigest, params)))
	p.SignatureInput = "sig1=" + params
	p.Signature = "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":"
	return p, nil
}

// Headers renders the proof as header lines, one "Name: value" per line, to
// copy into a web server's configuration or a hosting service's headers file.
func (p *DirectoryProof) Headers() string {
	return "Content-Type: " + p.ContentType + "\n" +
		"Content-Digest: " + p.ContentDigest + "\n" +
		"Signature-Input: " + p.SignatureInput + "\n" +
		"Signature: " + p.Signature + "\n"
}

// VerifyDirectoryProof checks a possession proof against the body the server
// sent and the authority the client asked for, using the key of the
// directory with the thumbprint the proof names. It does not read the
// current time into the decision except to refuse a proof created in the
// future or already expired.
func VerifyDirectoryProof(keys []DirKey, body []byte, authority, contentDigest, sigInput, signature string, now time.Time) error {
	if contentDigest != ContentDigest(body) {
		return errors.New("Content-Digest does not match the body")
	}
	label, params, ok := strings.Cut(sigInput, "=")
	if !ok || label == "" {
		return errors.New("Signature-Input is not a dictionary member")
	}
	m := proofParamsRe.FindStringSubmatch(params)
	if m == nil {
		return errors.New("Signature-Input is not the directory profile: covered components \"@authority\";req and content-digest, parameters created, expires, keyid, alg ed25519 and tag " + DirectoryTag)
	}
	created, _ := strconv.ParseInt(m[1], 10, 64)
	expires, _ := strconv.ParseInt(m[2], 10, 64)
	keyid := m[3]
	if created > now.Add(60*time.Second).Unix() {
		return errors.New("the proof was created in the future")
	}
	if now.Unix() >= expires {
		return errors.New("the proof has expired")
	}
	raw, ok := strings.CutPrefix(signature, label+"=:")
	raw, ok2 := strings.CutSuffix(raw, ":")
	if !ok || !ok2 {
		return errors.New("the Signature does not carry the same label as Signature-Input")
	}
	sig, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return errors.New("the Signature is not base64")
	}
	for _, k := range keys {
		if thumbprint(k.Key) == keyid {
			if !ed25519.Verify(k.Key, []byte(proofBase(authority, contentDigest, params)), sig) {
				return errors.New("the signature does not verify with the key " + keyid)
			}
			return nil
		}
	}
	return errors.New("no key in the directory has the thumbprint " + keyid)
}
