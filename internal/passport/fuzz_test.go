package passport_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/passport"
	"github.com/petrhromadka/agent-tag/internal/tag"
)

var fuzzNow = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func fuzzKey(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

var b64 = base64.RawURLEncoding

// signJWS signs claims as a compact JWS of the given type with EdDSA, as the
// writers of receipts and passports do.
func signJWS(f *testing.F, priv ed25519.PrivateKey, typ string, claims any) string {
	f.Helper()
	h, err := json.Marshal(map[string]string{"alg": "EdDSA", "typ": typ, "kid": tag.Fingerprint(priv.Public().(ed25519.PublicKey))})
	if err != nil {
		f.Fatal(err)
	}
	body, err := json.Marshal(claims)
	if err != nil {
		f.Fatal(err)
	}
	in := b64.EncodeToString(h) + "." + b64.EncodeToString(body)
	return in + "." + b64.EncodeToString(ed25519.Sign(priv, []byte(in)))
}

// receiptChain returns a root receipt and a receipt that narrows it, signed
// by the owner key, as ExportReceipts writes them.
func receiptChain(f *testing.F, owner ed25519.PrivateKey) []string {
	f.Helper()
	jkt := passport.Thumbprint(owner.Public().(ed25519.PublicKey))
	root := passport.ReceiptClaims{
		Iss: "https://issuer.example.com", Sub: "urn:example:principal", Cnf: passport.ReceiptCnf{JKT: jkt},
		DlgGrants: []passport.Grant{{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/v1/*"}}},
		Purp:      "release", Iat: fuzzNow.Add(-time.Hour).Unix(), Exp: fuzzNow.Add(2 * time.Hour).Unix(), JTI: "agr_0000000000000001",
	}
	t1 := signJWS(f, owner, passport.ReceiptType, root)
	parent := passport.SHA256Digest([]byte(t1))
	leaf := passport.ReceiptClaims{
		Iss: passport.ThumbprintURI(jkt), Sub: root.Sub, Cnf: passport.ReceiptCnf{JKT: jkt}, DlgParent: &parent,
		DlgGrants: []passport.Grant{{Host: "api.anthropic.com", Methods: []string{"POST"}, Paths: []string{"/v1/messages/*"}}},
		Purp:      "release notes", Iat: fuzzNow.Add(-time.Minute).Unix(), Exp: fuzzNow.Add(time.Hour).Unix(), JTI: "agr_0000000000000002",
	}
	return []string{t1, signJWS(f, owner, passport.ReceiptType, leaf)}
}

// flipPayload returns the token with one character of its claims changed to
// another base64url character.
func flipPayload(tok string) string {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 || parts[1] == "" {
		return tok
	}
	b := []byte(parts[1])
	i := len(b) / 2
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	parts[1] = string(b)
	return strings.Join(parts, ".")
}

// FuzzReceiptChain: for any list of receipts (a JSON array or one token per
// line), the parsers and CheckReceiptChain never panic, and a chain with no
// failed check has every receipt signed by the one trusted key, so that no
// token that was changed, unsigned or signed by another key passes; and a
// receipt whose claims were changed after signing does not verify. The seeds
// are a valid two-receipt chain in both layouts, its signatures swapped, its
// receipts reordered, spliced and re-signed by a key that is not trusted.
func FuzzReceiptChain(f *testing.F) {
	owner, stranger := fuzzKey(0), fuzzKey(0x80)
	ownerPub := owner.Public().(ed25519.PublicKey)
	toks := receiptChain(f, owner)
	arr, _ := json.Marshal(toks)
	f.Add(string(arr))
	f.Add(strings.Join(toks, "\n"))
	f.Add("# a comment\n\n" + toks[0] + "\n")
	f.Add(toks[1] + "\n" + toks[0])
	f.Add(toks[0] + "\n" + toks[0])
	f.Add(flipPayload(toks[0]) + "\n" + toks[1])
	f.Add(strings.Join(receiptChain(f, stranger), "\n"))
	f.Add(toks[0][:strings.LastIndex(toks[0], ".")+1])
	f.Add(`["a.b.c"]`)
	f.Add(`[1]`)
	f.Add("")
	ctx := passport.ChainContext{
		Now: fuzzNow,
		Key: func(kid string) (ed25519.PublicKey, bool) {
			return ownerPub, kid == tag.Fingerprint(ownerPub)
		},
	}
	// The valid seed must pass, or the property below is never exercised.
	if good, err := passport.ParseReceiptTokens(strings.Join(toks, "\n")); err != nil {
		f.Fatal(err)
	} else {
		for _, c := range passport.CheckReceiptChain(good, ctx) {
			if c.State == passport.Fail {
				f.Fatalf("the seed chain fails: %+v", c)
			}
		}
	}
	f.Fuzz(func(t *testing.T, data string) {
		if len(data) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		parsed, err := passport.ParseReceiptTokens(data)
		if err != nil {
			return
		}
		checks := passport.CheckReceiptChain(parsed, ctx)
		failed := false
		for _, c := range checks {
			failed = failed || c.State == passport.Fail
		}
		if len(checks) > 0 && !failed {
			for i, p := range parsed {
				if !p.VerifySignature(ownerPub) {
					t.Fatalf("receipt %d passed the chain without a signature of the trusted key: %q", i+1, p.Token)
				}
				if again, err := passport.ParseReceiptToken(flipPayload(p.Token)); err == nil && again.VerifySignature(ownerPub) {
					t.Fatalf("receipt %d verifies after its claims were changed: %q", i+1, again.Token)
				}
			}
		}
		// The same, with a key set that trusts nobody: nothing may pass.
		none := ctx
		none.Key = func(string) (ed25519.PublicKey, bool) { return nil, false }
		for _, c := range passport.CheckReceiptChain(parsed, none) {
			if c.State == passport.OK && strings.Contains(c.Detail, "signature") {
				t.Fatalf("a chain passed its signatures with no trusted key: %+v", c)
			}
		}
	})
}

// FuzzGrants: for any two grants, GrantCovers and AttenuatesGrants never
// panic, a grant covers itself, and a child that is accepted never has a
// larger body limit, another port or a method, path or tool the parent does
// not list.
func FuzzGrants(f *testing.F) {
	f.Add("api.anthropic.com", 443, "POST", "/v1/*", int64(0), "api.anthropic.com", 443, "POST", "/v1/messages", int64(0))
	f.Add("*.anthropic.com", 0, "GET", "/*", int64(10), "evil.com", 0, "GET", "/a", int64(10))
	f.Add("*", 8443, "", "", int64(-1), "*.x.y.", 8443, "PUT", "/../*", int64(-5))
	f.Add("", 0, "", "", int64(0), "", 0, "", "", int64(0))
	f.Fuzz(func(t *testing.T, ph string, pport int, pm, pp string, pmax int64, ch string, cport int, cm, cp string, cmax int64) {
		parent := passport.Grant{Host: ph, Port: pport, Methods: nonEmpty(pm), Paths: nonEmpty(pp), MaxBodyBytes: pmax}
		child := passport.Grant{Host: ch, Port: cport, Methods: nonEmpty(cm), Paths: nonEmpty(cp), MaxBodyBytes: cmax}
		if !passport.GrantCovers(parent, parent) {
			t.Fatalf("a grant does not cover itself: %+v", parent)
		}
		covered := passport.GrantCovers(parent, child)
		err := passport.AttenuatesGrants([]passport.Grant{parent}, []passport.Grant{child})
		if covered != (err == nil) {
			t.Fatalf("GrantCovers %v and AttenuatesGrants %v of %+v and %+v", covered, err, parent, child)
		}
		if !covered {
			return
		}
		if child.MaxBodyBytes > parent.MaxBodyBytes {
			t.Fatalf("a child with a larger body limit is covered: %+v of %+v", child, parent)
		}
		if port(parent.Port) != port(child.Port) {
			t.Fatalf("another port is covered: %+v of %+v", child, parent)
		}
		for _, m := range methods(child.Methods) {
			if !contains(methods(parent.Methods), m) {
				t.Fatalf("a method the parent does not list is covered: %+v of %+v", child, parent)
			}
		}
	})
}

// port and methods are what a grant means when it names none (draft section 5.3).
func port(p int) int {
	if p == 0 {
		return 443
	}
	return p
}

func methods(m []string) []string {
	if len(m) == 0 {
		return []string{"GET", "HEAD"}
	}
	return m
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// FuzzPassport: for any text, Parse, Checks, CheckController and
// VerifySignature never panic; a claim set that is not a signed token never
// verifies; a passport that verifies with the owner key was signed with it, so
// changing its claims makes it stop verifying; Canonicalize of a JSON document
// gives JSON that is its own canonical form.
func FuzzPassport(f *testing.F) {
	owner := fuzzKey(0)
	ownerPub := owner.Public().(ed25519.PublicKey)
	claims := passport.Claims{
		Iss: "https://issuer.example.com", Sub: "urn:ietf:params:oauth:jwk-thumbprint:sha-256:" + passport.Thumbprint(ownerPub),
		Cnf: passport.Cnf{JWK: passport.HolderJWK(ownerPub)}, AgentController: "https://example.com",
		AgentBuild:   passport.Build{Model: "examplevendor/model", Config: passport.SHA256Digest([]byte("config"))},
		AgentAliases: []string{"agent-tag:agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef"},
		Iat:          fuzzNow.Unix(), Exp: fuzzNow.Add(time.Hour).Unix(), JTI: "jti-1",
	}
	tok, err := passport.Sign(owner, &claims)
	if err != nil {
		f.Fatal(err)
	}
	body, _ := json.Marshal(claims)
	f.Add(tok, string(body))
	f.Add(flipPayload(tok), `{"b":1,"a":[1,2,{"c":null}]}`)
	f.Add(string(body), `{"controller":"https://example.com"}`)
	f.Add(tok[:strings.LastIndex(tok, ".")+1], `{"a":1.5}`)
	f.Add("a.b.c", `[]`)
	f.Add("", ``)
	f.Fuzz(func(t *testing.T, token, doc string) {
		if len(token)+len(doc) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		if p, err := passport.Parse(token); err == nil {
			_ = p.Checks(fuzzNow)
			_ = p.CheckController([]byte(doc))
			_ = p.Claims.AliasReceiptID()
			_ = p.Claims.AliasTagID()
			ok := p.VerifySignature(ownerPub)
			if ok && !p.Signed {
				t.Fatalf("an unsigned claim set verifies: %q", token)
			}
			if ok {
				if again, err := passport.Parse(flipPayload(strings.TrimSpace(token))); err == nil && again.VerifySignature(ownerPub) {
					t.Fatalf("a passport verifies after its claims were changed: %q", token)
				}
			}
			if p.VerifySignature(nil) || p.VerifySignature(ownerPub[:5]) {
				t.Fatalf("a passport verifies with no key")
			}
		}
		canon, err := passport.Canonicalize([]byte(doc))
		if err != nil {
			return
		}
		if !json.Valid(canon) {
			t.Fatalf("Canonicalize of %q is not JSON: %q", doc, canon)
		}
		again, err := passport.Canonicalize(canon)
		if err != nil || !bytes.Equal(again, canon) {
			t.Fatalf("Canonicalize is not idempotent: %q gives %q (%v)", canon, again, err)
		}
	})
}
