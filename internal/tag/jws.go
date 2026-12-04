package tag

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
)

// JWS media types (the "typ" header) of format version 2. The type is part of
// the signed header, so a revocation list can never verify as a tag or the
// other way round.
const (
	TagType        = "agent-tag+jwt"
	RevocationType = "agent-tag-rl+jwt"
	jwsAlg         = "EdDSA"
)

// jwsHeader is the protected header of a version 2 token, emitted in this
// member order. Verifiers check the transmitted bytes and never re-serialize.
type jwsHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid"`
}

// sealJWS signs raw as a compact JWS (RFC 7515) with EdDSA (RFC 8037).
func sealJWS(typ string, priv ed25519.PrivateKey, raw []byte) (string, error) {
	h, err := json.Marshal(jwsHeader{Alg: jwsAlg, Typ: typ, Kid: Fingerprint(priv.Public().(ed25519.PublicKey))})
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(raw)
	return input + "." + b64.EncodeToString(ed25519.Sign(priv, []byte(input))), nil
}

// jws is a decoded, not yet verified, compact JWS.
type jws struct {
	kid    string
	raw    []byte // payload bytes
	signed []byte // the JWS signing input
	sig    []byte
}

// openJWS decodes a compact JWS of the given type and checks its header: alg
// EdDSA, the expected typ, a 32 hex character kid, and no "crit" member
// (extensions this implementation does not understand must not be ignored).
func openJWS(typ, token string) (*jws, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("%w: expected <header>.<payload>.<signature>", ErrMalformed)
	}
	hraw, err := b64.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: header encoding", ErrMalformed)
	}
	var h map[string]json.RawMessage
	if err := json.Unmarshal(hraw, &h); err != nil {
		return nil, fmt.Errorf("%w: header is not a JSON object", ErrMalformed)
	}
	if _, ok := h["crit"]; ok {
		return nil, fmt.Errorf("%w: unsupported critical header", ErrMalformed)
	}
	var hdr jwsHeader
	if err := json.Unmarshal(hraw, &hdr); err != nil {
		return nil, fmt.Errorf("%w: header members", ErrMalformed)
	}
	if hdr.Alg != jwsAlg {
		return nil, fmt.Errorf("%w: unsupported alg %q", ErrMalformed, hdr.Alg)
	}
	if hdr.Typ != typ {
		return nil, fmt.Errorf("%w: typ %q, want %q", ErrMalformed, hdr.Typ, typ)
	}
	if !isHex(hdr.Kid, 2*fingerprintBytes) {
		return nil, fmt.Errorf("%w: header kid must be a 32 hex character fingerprint", ErrMalformed)
	}
	raw, err := b64.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("%w: payload encoding", ErrMalformed)
	}
	sig, err := b64.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("%w: signature encoding", ErrMalformed)
	}
	return &jws{kid: hdr.Kid, raw: raw, signed: []byte(parts[0] + "." + parts[1]), sig: sig}, nil
}
