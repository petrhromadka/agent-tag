// Package card signs and verifies A2A Agent Cards and builds Signature Agent Cards.
//
// An A2A v1.0 Agent Card (a2a-protocol.org specification, section 8.4) carries detached JWS
// signatures in its top-level "signatures" array. The signed payload is the card without that
// array, in the RFC 8785 canonical form, and the signing input is
// BASE64URL(protected header) "." BASE64URL(payload), exactly as the reference library
// (github.com/a2aproject/a2a-go/v2/a2acrypto) computes it; a vector it produced is in testdata
// and checked by the tests.
//
// agent-tag signs with the owner key (Ed25519, alg EdDSA) and names it by its RFC 7638 thumbprint
// in kid, the same kid the key directory (spec section 15.5) publishes. Verification is offline:
// the kid must name a key this machine trusts, and jku, which the card's signer controls, is read
// and shown but never fetched, because a forger could serve both a fake card and a key set that
// verifies it.
package card

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/petrhromadka/agent-tag/internal/passport"
)

// The JWS header parameters agent-tag writes and accepts.
const (
	Alg = "EdDSA"
	Typ = "JOSE"
)

var b64 = base64.RawURLEncoding

// Signature is one entry of the card's "signatures" array (AgentCardSignature): an RFC 7515 JWS
// in the JSON serialization, detached from its payload.
type Signature struct {
	Protected string         `json:"protected"`
	Signature string         `json:"signature"`
	Header    map[string]any `json:"header,omitempty"`
}

// Document is a parsed Agent Card.
type Document struct {
	Raw        []byte
	Name       string
	Org        string // provider.organization
	Signatures []Signature
	members    []member
	closeAt    int // offset of the closing brace of the top-level object
}

// member is one top-level member of the card: where its value lies in Raw.
type member struct {
	key        string
	start, end int
}

// Parse reads an Agent Card: one JSON object in UTF-8 without duplicate member names (a parser
// that kept the first of two "name" members and one that kept the last would read two cards from
// one signature).
func Parse(data []byte) (*Document, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("the card is not valid UTF-8")
	}
	if err := checkNoDuplicates(data); err != nil {
		return nil, err
	}
	d := &Document{Raw: data}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, fmt.Errorf("the card is not JSON: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return nil, errors.New("the card is not a JSON object")
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, fmt.Errorf("the card is not JSON: %w", err)
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, fmt.Errorf("the card is not JSON: %w", err)
		}
		end := int(dec.InputOffset())
		d.members = append(d.members, member{key: keyTok.(string), start: end - len(raw), end: end})
	}
	if _, err := dec.Token(); err != nil {
		return nil, fmt.Errorf("the card is not JSON: %w", err)
	}
	d.closeAt = int(dec.InputOffset()) - 1
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("the card is not JSON: data after the object")
	}
	for _, m := range d.members {
		raw := data[m.start:m.end]
		switch m.key {
		case "name":
			d.Name = stringOf(raw)
		case "provider":
			var p struct {
				Organization string `json:"organization"`
			}
			if json.Unmarshal(raw, &p) == nil {
				d.Org = p.Organization
			}
		case "signatures":
			if err := json.Unmarshal(raw, &d.Signatures); err != nil {
				return nil, fmt.Errorf("signatures is not an array of {protected, signature}: %w", err)
			}
		}
	}
	return d, nil
}

func stringOf(raw []byte) string {
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// checkNoDuplicates refuses an object, at any depth, that names a member twice.
func checkNoDuplicates(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	type frame struct {
		object bool
		keys   map[string]bool
		expect bool // in an object: the next string token is a member name
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("the card is not JSON: %w", err)
		}
		var top *frame
		if n := len(stack); n > 0 {
			top = stack[n-1]
		}
		if s, ok := tok.(string); ok && top != nil && top.object && top.expect {
			if top.keys[s] {
				return fmt.Errorf("the card names the member %q twice", s)
			}
			top.keys[s] = true
			top.expect = false
			continue
		}
		switch v := tok.(type) {
		case json.Delim:
			switch v {
			case '{':
				stack = append(stack, &frame{object: true, keys: map[string]bool{}, expect: true})
			case '[':
				stack = append(stack, &frame{})
			default:
				stack = stack[:len(stack)-1]
				if n := len(stack); n > 0 && stack[n-1].object {
					stack[n-1].expect = true
				}
			}
		default:
			if top != nil && top.object {
				top.expect = true
			}
		}
	}
}

// Payload returns what is signed: the card without its top-level "signatures", in the RFC 8785
// form. Like the reference library, it signs the card as written. The A2A specification asks for
// members with protocol buffer default values to be left out of the card first; only the card's
// author knows which members are optional, so Defaults lists the members a verifier that
// removes defaults would drop.
func (d *Document) Payload() ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(d.Raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	delete(obj, "signatures")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, err
	}
	out, err := passport.CanonicalizeNumbers(buf.Bytes())
	if err != nil {
		return nil, fmt.Errorf("canonicalize the card: %w", err)
	}
	return out, nil
}

// Defaults lists the JSON paths of members that hold a protocol buffer default for a
// repeated, string or object member: null, "", [] or {}. A2A verifiers that remove defaults
// before canonicalizing would compute another payload than the one signed here. (false and 0 are
// not listed: an optional boolean set to false must stay in the card.)
func (d *Document) Defaults() []string {
	var obj any
	dec := json.NewDecoder(bytes.NewReader(d.Raw))
	dec.UseNumber()
	if dec.Decode(&obj) != nil {
		return nil
	}
	var out []string
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch x := v.(type) {
		case map[string]any:
			for k, e := range x {
				if path == "" && k == "signatures" {
					continue
				}
				p := k
				if path != "" {
					p = path + "." + k
				}
				if isDefault(e) {
					out = append(out, p)
				}
				walk(p, e)
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), e)
			}
		}
	}
	walk("", obj)
	sort.Strings(out)
	return out
}

func isDefault(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}

// Sign signs the card with an owner key. kid names the key (the thumbprint of the key, as the
// key directory does) and jku, when not empty, is written into the protected header for
// information only. The signature is deterministic.
func Sign(d *Document, priv ed25519.PrivateKey, kid, jku string) (Signature, error) {
	if kid == "" {
		return Signature{}, errors.New("a signature needs a kid")
	}
	payload, err := d.Payload()
	if err != nil {
		return Signature{}, err
	}
	header := map[string]any{"alg": Alg, "kid": kid, "typ": Typ}
	if jku != "" {
		header["jku"] = jku
	}
	protectedJSON, err := json.Marshal(header)
	if err != nil {
		return Signature{}, err
	}
	protected := b64.EncodeToString(protectedJSON)
	sig := ed25519.Sign(priv, []byte(protected+"."+b64.EncodeToString(payload)))
	return Signature{Protected: protected, Signature: b64.EncodeToString(sig)}, nil
}

// KID returns the kid of a signature's protected header, "" when it has none.
func (s Signature) KID() string {
	h, err := s.header()
	if err != nil {
		return ""
	}
	kid, _ := h["kid"].(string)
	return kid
}

func (s Signature) header() (map[string]any, error) {
	raw, err := b64.DecodeString(s.Protected)
	if err != nil {
		return nil, errors.New("the protected header is not base64url")
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil || h == nil {
		return nil, errors.New("the protected header is not a JSON object")
	}
	return h, nil
}

// WithSignature returns the card with sig added to its signatures. A signature of the same kid
// is replaced (the card was edited and signed again); others stay, as A2A allows several for key
// rotation. The card is otherwise left byte for byte as it was written, member order and
// indentation included.
func (d *Document) WithSignature(sig Signature) ([]byte, error) {
	sigs := make([]Signature, 0, len(d.Signatures)+1)
	for _, s := range d.Signatures {
		if kid := s.KID(); kid == "" || kid != sig.KID() {
			sigs = append(sigs, s)
		}
	}
	sigs = append(sigs, sig)

	pretty := bytes.IndexByte(d.Raw, '\n') >= 0
	indent := ""
	if pretty {
		// The white space after the first line break names the indent unit.
		rest := d.Raw[bytes.IndexByte(d.Raw, '\n')+1:]
		indent = string(rest[:len(rest)-len(bytes.TrimLeft(rest, " \t"))])
		if indent == "" {
			indent = "  "
		}
	}
	var arr []byte
	var err error
	if pretty {
		arr, err = marshalNoEscape(sigs, indent, indent)
	} else {
		arr, err = marshalNoEscape(sigs, "", "")
	}
	if err != nil {
		return nil, err
	}
	for _, m := range d.members {
		if m.key == "signatures" {
			out := append([]byte{}, d.Raw[:m.start]...)
			out = append(out, arr...)
			return append(out, d.Raw[m.end:]...), nil
		}
	}
	head := bytes.TrimRight(d.Raw[:d.closeAt], " \t\r\n")
	tail := d.Raw[d.closeAt:]
	out := append([]byte{}, head...)
	if len(d.members) > 0 {
		out = append(out, ',')
	}
	if pretty {
		out = append(out, '\n')
		out = append(out, indent...)
		out = append(out, `"signatures": `...)
		out = append(out, arr...)
		out = append(out, '\n')
	} else {
		out = append(out, `"signatures":`...)
		out = append(out, arr...)
	}
	return append(out, tail...), nil
}

func marshalNoEscape(v any, prefix, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent(prefix, indent)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// Result is the verdict on one signature.
type Result struct {
	Index int
	Kid   string
	Alg   string
	// Jku is the URL the signer named for its key set. It is shown and never fetched.
	Jku string
	// Key is the trusted key that verified the signature, nil when it did not.
	Key ed25519.PublicKey
	// Err says why the signature does not count, nil when it verifies.
	Err error
}

// Resolver maps the kid of a signature to a key this machine trusts.
type Resolver func(kid string) (ed25519.PublicKey, bool)

// Verify checks every signature of the card against keys the verifier already trusts: the kid
// of a signature must resolve to one, the header must be what agent-tag signs (EdDSA, no
// critical extensions) and the Ed25519 signature must cover the card as it is now.
func (d *Document) Verify(resolve Resolver) []Result {
	payload, perr := d.Payload()
	var out []Result
	for i, s := range d.Signatures {
		r := Result{Index: i}
		r.Err = func() error {
			h, err := s.header()
			if err != nil {
				return err
			}
			r.Alg, _ = h["alg"].(string)
			r.Kid, _ = h["kid"].(string)
			r.Jku, _ = h["jku"].(string)
			switch {
			case r.Alg == "":
				return errors.New("the protected header has no alg")
			case strings.EqualFold(r.Alg, "none"):
				return errors.New("alg none is refused")
			case r.Alg != Alg:
				return fmt.Errorf("alg %s is not supported: agent-tag trusts Ed25519 owner keys (alg %s)", r.Alg, Alg)
			case r.Kid == "":
				return errors.New("the protected header has no kid")
			}
			if _, crit := h["crit"]; crit {
				return errors.New("the protected header has crit extensions, which agent-tag does not understand")
			}
			if perr != nil {
				return perr
			}
			key, ok := resolve(r.Kid)
			if !ok {
				return fmt.Errorf("kid %s is not a key this machine trusts (agent-tag trust <key file>, or agent-tag pull)", r.Kid)
			}
			sig, err := b64.DecodeString(s.Signature)
			if err != nil || len(sig) != ed25519.SignatureSize {
				return errors.New("the signature is not a base64url Ed25519 signature")
			}
			if !ed25519.Verify(key, []byte(s.Protected+"."+b64.EncodeToString(payload)), sig) {
				return errors.New("the signature does not match the card: it was changed after signing, or another key signed it")
			}
			r.Key = key
			return nil
		}()
		out = append(out, r)
	}
	return out
}
