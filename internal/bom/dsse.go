package bom

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"

	"github.com/petrhromadka/agent-tag/internal/tag"
)

// PayloadType is the DSSE payload type of an in-toto Statement.
const PayloadType = "application/vnd.in-toto+json"

// Envelope is a DSSE envelope (Dead Simple Signing Envelope, protocol 1.0.2):
// a payload, what it is, and signatures over the pre-authentication encoding
// of both, so that a signature cannot be moved to another payload type.
type Envelope struct {
	// PayloadType says how to read the payload.
	PayloadType string `json:"payloadType"`
	// Payload is the serialized body, base64 encoded.
	Payload string `json:"payload"`
	// Signatures sign the pre-authentication encoding of the type and body.
	Signatures []Signature `json:"signatures"`
}

// Signature is one signature of an Envelope.
type Signature struct {
	// KeyID is an unauthenticated hint at the key; it narrows the keys to
	// try and decides nothing.
	KeyID string `json:"keyid,omitempty"`
	// Sig is the signature, base64 encoded.
	Sig string `json:"sig"`
}

// PAE is the pre-authentication encoding of DSSE: "DSSEv1", the length of
// the type and the type, the length of the body and the body, joined by
// single spaces, so that two different (type, body) pairs never encode alike.
func PAE(payloadType string, body []byte) []byte {
	head := "DSSEv1 " + strconv.Itoa(len(payloadType)) + " " + payloadType + " " + strconv.Itoa(len(body)) + " "
	return append([]byte(head), body...)
}

// Sign wraps body in an envelope of payloadType, signed with an Ed25519 key.
// The key id hint is the key's fingerprint, as tags name their keys.
func Sign(priv ed25519.PrivateKey, payloadType string, body []byte) (*Envelope, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("the signing key is not an Ed25519 private key")
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("the signing key has no public part")
	}
	sig := ed25519.Sign(priv, PAE(payloadType, body))
	return &Envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
		Signatures:  []Signature{{KeyID: tag.Fingerprint(pub), Sig: base64.StdEncoding.EncodeToString(sig)}},
	}, nil
}

// Marshal writes the envelope as indented JSON with a final newline.
func (e *Envelope) Marshal() ([]byte, error) {
	out, err := marshalIndent(e)
	if err != nil {
		return nil, err
	}
	return append(out, '\n'), nil
}

// ParseEnvelope reads a DSSE envelope. It refuses an envelope without a
// payload type, a payload or a signature, and members it does not know,
// because an envelope that says more than it signs is a way to smuggle text
// past a reader.
func ParseEnvelope(data []byte) (*Envelope, error) {
	var e Envelope
	if err := strictJSON(data, &e); err != nil {
		return nil, fmt.Errorf("not a DSSE envelope: %w", err)
	}
	switch {
	case e.PayloadType == "":
		return nil, errors.New("not a DSSE envelope: no payloadType")
	case e.Payload == "":
		return nil, errors.New("not a DSSE envelope: no payload")
	case len(e.Signatures) == 0:
		return nil, errors.New("the envelope carries no signature")
	}
	return &e, nil
}

// Body returns the decoded payload. DSSE lets a signer use either base64
// alphabet, padded or not, and a verifier must accept all four.
func (e *Envelope) Body() ([]byte, error) {
	return decodeBase64(e.Payload)
}

func decodeBase64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("the payload is not base64")
}

// SigResult is the outcome for one signature of an envelope.
type SigResult struct {
	Index int
	KeyID string
	// Key is the trusted key that verified, when Err is nil.
	Key ed25519.PublicKey
	Err error
}

// Verify checks every signature of the envelope against the trusted keys. A
// signature verifies when one trusted key does: the key id hint only narrows
// which keys are tried (a hint that names no trusted key is an error, and so
// is a signature that none verifies).
func (e *Envelope) Verify(trusted []ed25519.PublicKey) []SigResult {
	body, bodyErr := e.Body()
	out := make([]SigResult, 0, len(e.Signatures))
	for i, s := range e.Signatures {
		r := SigResult{Index: i, KeyID: s.KeyID}
		switch {
		case bodyErr != nil:
			r.Err = bodyErr
		default:
			r.Key, r.Err = verifyOne(s, e.PayloadType, body, trusted)
		}
		out = append(out, r)
	}
	return out
}

func verifyOne(s Signature, payloadType string, body []byte, trusted []ed25519.PublicKey) (ed25519.PublicKey, error) {
	sig, err := decodeBase64(s.Sig)
	if err != nil {
		return nil, errors.New("the signature is not base64")
	}
	var candidates []ed25519.PublicKey
	for _, k := range trusted {
		if s.KeyID == "" || tag.KeyID(k) == tag.ShortKeyID(s.KeyID) {
			candidates = append(candidates, k)
		}
	}
	if len(candidates) == 0 {
		if s.KeyID == "" {
			return nil, errors.New("this machine trusts no key (agent-tag trust <key file>, or agent-tag pull)")
		}
		return nil, fmt.Errorf("key %s is not a trusted key (agent-tag trust <key file>, or agent-tag pull)", s.KeyID)
	}
	pae := PAE(payloadType, body)
	for _, k := range candidates {
		if ed25519.Verify(k, pae, sig) {
			return k, nil
		}
	}
	return nil, errors.New("the signature does not verify: the statement was changed after it was signed, or another key signed it")
}
