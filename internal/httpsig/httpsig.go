// Package httpsig implements the part of RFC 9421 (HTTP Message Signatures)
// that agent-tag launch proofs use, with the structured fields of RFC 8941
// that its header fields need and the Content-Digest field of RFC 9530. See
// docs/spec.md section 14.
//
// Signatures are Ed25519 ("ed25519", RFC 9421 section 3.3.6). Covered
// components may be the derived components @method, @target-uri, @authority,
// @scheme, @path and @query, and header fields by their lowercase name;
// component parameters (;sf, ;key, ;bs, ;req, ;name, ;tr) are not supported.
package httpsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
)

const (
	// Label is the label of an agent-tag signature in the Signature-Input
	// and Signature fields.
	Label = "agent-tag"
	// ProofTag is the value of the "tag" signature parameter of an agent-tag
	// launch proof (RFC 9421 section 2.3).
	ProofTag = "agent-tag"
	// Alg is the value of the "alg" signature parameter.
	Alg = "ed25519"
)

// Components are the covered components of an agent-tag launch proof, in
// the order the sidecar signs them.
var Components = []string{"@method", "@target-uri", "content-digest"}

var (
	// ErrNoSignature reports that the request has no signature with the label.
	ErrNoSignature = errors.New("no signature with this label")
	// ErrMalformed reports Signature-Input, Signature or Content-Digest
	// fields that do not parse, or a component this package does not support.
	ErrMalformed = errors.New("malformed signature fields")
	// ErrVerify reports a signature that does not verify.
	ErrVerify = errors.New("signature does not verify")
	// ErrDigest reports a Content-Digest that does not match the body.
	ErrDigest = errors.New("content digest does not match the body")
)

// Message is what the covered components are computed from.
type Message struct {
	// Method is the request method, as sent (@method).
	Method string
	// TargetURI is the absolute target URI, scheme://authority/path?query
	// (@target-uri); @authority, @scheme, @path and @query derive from it.
	TargetURI string
	// Header holds the request's header fields.
	Header http.Header
}

// Params are the signature parameters (RFC 9421 section 2.3). Sign
// serializes them in this order and leaves out empty ones.
type Params struct {
	Created int64  // created, Unix seconds
	Expires int64  // expires, Unix seconds; 0 when absent
	Nonce   string // nonce
	KeyID   string // keyid
	Alg     string // alg
	Tag     string // tag
}

// ContentDigest returns the Content-Digest field value for body with the
// sha-256 algorithm (RFC 9530): sha-256=:<base64 of the SHA-256>:.
func ContentDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

// CheckContentDigest checks a Content-Digest field value against body. The
// field must be a dictionary with a sha-256 member that matches; a sha-512
// member, when present, must match too; other algorithms are ignored.
func CheckContentDigest(field string, body []byte) error {
	members, err := parseSFDictionary(field)
	if err != nil {
		return err
	}
	digest := func(alg string, want []byte) error {
		for _, m := range members {
			if m.key != alg {
				continue
			}
			if m.inner || m.item.val.kind != sfBytes {
				return sfFail("content-digest %s is not a byte sequence", alg)
			}
			if !bytes.Equal(m.item.val.b, want) {
				return fmt.Errorf("%w: %s", ErrDigest, alg)
			}
			return nil
		}
		return errNoDigest
	}
	sum256 := sha256.Sum256(body)
	if err := digest("sha-256", sum256[:]); err != nil {
		if errors.Is(err, errNoDigest) {
			return sfFail("content-digest has no sha-256 member")
		}
		return err
	}
	sum512 := sha512.Sum512(body)
	if err := digest("sha-512", sum512[:]); err != nil && !errors.Is(err, errNoDigest) {
		return err
	}
	return nil
}

// SignatureBase returns the signature base of RFC 9421 section 2.5 for the
// covered components and parameters.
func SignatureBase(m Message, components []string, p Params) (string, error) {
	ser, err := serializeParams(components, p)
	if err != nil {
		return "", err
	}
	return signatureBase(m, components, ser)
}

// Sign signs the message with key and returns the values of the
// Signature-Input and Signature fields, each a dictionary with the one
// member label.
func Sign(m Message, label string, components []string, p Params, key ed25519.PrivateKey) (input, signature string, err error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", "", fmt.Errorf("%w: not an Ed25519 private key", ErrMalformed)
	}
	lbl, err := serKey(label)
	if err != nil {
		return "", "", err
	}
	ser, err := serializeParams(components, p)
	if err != nil {
		return "", "", err
	}
	base, err := signatureBase(m, components, ser)
	if err != nil {
		return "", "", err
	}
	sig := ed25519.Sign(key, []byte(base))
	return lbl + "=" + ser, lbl + "=:" + base64.StdEncoding.EncodeToString(sig) + ":", nil
}

// Signature is one signature of a request.
type Signature struct {
	Label      string
	Components []string
	Params     Params
	Value      []byte

	// sigParams is the canonical serialization of the received inner list
	// with every parameter, known or not, in received order; Verify signs
	// over it. Empty for a Signature not made by Parse.
	sigParams string
}

// Parse finds the signature with the label in the Signature-Input and
// Signature fields of h. Each field may occur several times and hold several
// members; members with other labels are ignored. A label without a
// signature, or the other way round, is malformed; no member with the label
// at all is ErrNoSignature.
func Parse(h http.Header, label string) (*Signature, error) {
	inputs, err := parseField(h, "Signature-Input")
	if err != nil {
		return nil, err
	}
	sigs, err := parseField(h, "Signature")
	if err != nil {
		return nil, err
	}
	in, hasIn := findMember(inputs, label)
	sg, hasSig := findMember(sigs, label)
	switch {
	case !hasIn && !hasSig:
		return nil, ErrNoSignature
	case !hasIn:
		return nil, sfFail("signature %q has no Signature-Input member", label)
	case !hasSig:
		return nil, sfFail("Signature-Input member %q has no signature", label)
	}
	if !in.inner {
		return nil, sfFail("Signature-Input member %q is not an inner list", label)
	}
	if sg.inner || sg.item.val.kind != sfBytes {
		return nil, sfFail("signature %q is not a byte sequence", label)
	}
	if len(sg.item.val.b) != ed25519.SignatureSize {
		return nil, sfFail("signature %q is not a 64 byte Ed25519 signature", label)
	}
	s := &Signature{Label: label, Value: sg.item.val.b}
	for _, it := range in.list {
		if it.val.kind != sfString {
			return nil, sfFail("covered component is not a string")
		}
		if len(it.params) > 0 {
			return nil, sfFail("component parameters are not supported (%q)", it.val.s)
		}
		s.Components = append(s.Components, it.val.s)
	}
	if err := checkComponents(s.Components); err != nil {
		return nil, err
	}
	for _, q := range in.params {
		switch q.key {
		case "created", "expires":
			if q.val.kind != sfInteger {
				return nil, sfFail("parameter %s is not an integer", q.key)
			}
			if q.key == "created" {
				s.Params.Created = q.val.n
			} else {
				s.Params.Expires = q.val.n
			}
		case "nonce", "keyid", "alg", "tag":
			if q.val.kind != sfString {
				return nil, sfFail("parameter %s is not a string", q.key)
			}
			switch q.key {
			case "nonce":
				s.Params.Nonce = q.val.s
			case "keyid":
				s.Params.KeyID = q.val.s
			case "alg":
				s.Params.Alg = q.val.s
			default:
				s.Params.Tag = q.val.s
			}
		}
	}
	if s.sigParams, err = serInnerList(in.list, in.params); err != nil {
		return nil, err
	}
	return s, nil
}

// Verify recomputes the signature base from m, with the parameters exactly
// as received, and verifies the signature with pub.
func (s *Signature) Verify(m Message, pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: not an Ed25519 public key", ErrVerify)
	}
	ser := s.sigParams
	if ser == "" {
		var err error
		if ser, err = serializeParams(s.Components, s.Params); err != nil {
			return err
		}
	}
	base, err := signatureBase(m, s.Components, ser)
	if err != nil {
		return err
	}
	if len(s.Value) != ed25519.SignatureSize || !ed25519.Verify(pub, []byte(base), s.Value) {
		return ErrVerify
	}
	return nil
}

// AcceptSignature returns an Accept-Signature field value (RFC 9421 section
// 5.1) that asks for an agent-tag launch proof, for 401 responses.
func AcceptSignature() string {
	return acceptSignature
}
