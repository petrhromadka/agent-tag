package bom_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/petrhromadka/agent-tag/internal/bom"
	"github.com/petrhromadka/agent-tag/internal/inventory"
)

func fuzzKey(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func readSeed(f *testing.F, name string) []byte {
	f.Helper()
	data, err := os.ReadFile("testdata/golden/" + name)
	if err != nil {
		f.Fatal(err)
	}
	return data
}

// signedBy reports, without the verifier's code, whether the envelope in data
// carries a signature that pub made over the pre-authentication encoding of its
// type and payload (DSSE 1.0.2: the signature and the payload may be in any of
// the four base64 alphabets).
func signedBy(data []byte, pub ed25519.PublicKey) bool {
	var env struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
		Signatures  []struct {
			Sig string `json:"sig"`
		} `json:"signatures"`
	}
	if json.Unmarshal(data, &env) != nil {
		return false
	}
	decode := func(s string) [][]byte {
		var out [][]byte
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(s); err == nil {
				out = append(out, b)
			}
		}
		return out
	}
	for _, body := range decode(env.Payload) {
		pae := []byte("DSSEv1 " + itoa(len(env.PayloadType)) + " " + env.PayloadType + " " + itoa(len(body)) + " ")
		pae = append(pae, body...)
		for _, s := range env.Signatures {
			for _, sig := range decode(s.Sig) {
				if ed25519.Verify(pub, pae, sig) {
					return true
				}
			}
		}
	}
	return false
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// flip returns data with the bit of one byte changed.
func flip(data []byte, at int) []byte {
	if len(data) == 0 {
		return data
	}
	out := append([]byte(nil), data...)
	out[at%len(out)] ^= 0x01
	return out
}

// FuzzEnvelope: for any bytes, ParseEnvelope, Body, PAE and Verify never
// panic; with no trusted key, or with a key that did not sign, no signature
// verifies; with the key that signed, a signature verifies only when that key
// made a signature over the pre-authentication encoding of the envelope's
// payload type and payload (checked here by a second implementation), and
// every key a result names is one of the trusted keys. The seeds are the
// golden envelope of the claude-code BOM, the same one with a changed byte,
// and the shapes ParseEnvelope refuses.
func FuzzEnvelope(f *testing.F) {
	owner, stranger := fuzzKey(0), fuzzKey(0x40)
	ownerPub, strangerPub := owner.Public().(ed25519.PublicKey), stranger.Public().(ed25519.PublicKey)
	golden := readSeed(f, "claude-code.dsse.json")
	f.Add(golden)
	f.Add(flip(golden, 400))
	f.Add(bytes.Replace(golden, []byte(`"payloadType": "application/vnd.in-toto+json"`), []byte(`"payloadType": "text/plain"`), 1))
	f.Add(bytes.Replace(golden, []byte(`"signatures"`), []byte(`"extra": 1, "signatures"`), 1))
	for _, body := range []string{"hello world", "", `{"_type":"x"}`} {
		for _, key := range []ed25519.PrivateKey{owner, stranger} {
			env, err := bom.Sign(key, bom.PayloadType, []byte(body))
			if err != nil {
				f.Fatal(err)
			}
			out, _ := json.Marshal(env)
			f.Add(out)
		}
	}
	f.Add([]byte(`{"payloadType":"t","payload":"AA","signatures":[{"sig":"AA"},{"keyid":"x","sig":"!!"}]}`))
	f.Add([]byte(`{"payloadType":"t","payload":"AA","signatures":[]}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		env, err := bom.ParseEnvelope(data)
		if err != nil {
			return
		}
		if body, err := env.Body(); err == nil {
			_ = bom.PAE(env.PayloadType, body)
		}
		for _, trusted := range [][]ed25519.PublicKey{nil, {}, {strangerPub}, {ownerPub}, {strangerPub, ownerPub}} {
			res := env.Verify(trusted)
			if len(res) != len(env.Signatures) {
				t.Fatalf("%d results for %d signatures", len(res), len(env.Signatures))
			}
			for _, r := range res {
				if r.Err != nil {
					continue
				}
				found := false
				for _, k := range trusted {
					found = found || k.Equal(r.Key)
				}
				if !found {
					t.Fatalf("a signature verified with a key that is not trusted: %x", r.Key)
				}
				if !signedBy(data, r.Key) {
					t.Fatalf("a signature verified that the key did not make over the payload: %s", data)
				}
			}
		}
		if len(env.Verify(nil)) > 0 {
			for _, r := range env.Verify(nil) {
				if r.Err == nil {
					t.Fatal("a signature verified with no trusted key")
				}
			}
		}
	})
}

// FuzzSignVerify: for any payload type and body, an envelope signed with a
// key verifies with that key and no other, its body is what was signed, and a
// change to the type, the body or the signature stops it verifying. The
// pre-authentication encoding of two different pairs is never equal.
func FuzzSignVerify(f *testing.F) {
	f.Add("application/vnd.in-toto+json", []byte(`{"_type":"https://in-toto.io/Statement/v1"}`), "text/plain", []byte("x"), 0)
	f.Add("a 1 b", []byte("2 c"), "a", []byte("1 b 2 c"), 3)
	f.Add("", []byte(nil), "", []byte(nil), 0)
	f.Add("t\x00", []byte("é"), "t", []byte("\x00 é"), 9)
	owner, stranger := fuzzKey(0), fuzzKey(0x40)
	ownerPub, strangerPub := owner.Public().(ed25519.PublicKey), stranger.Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, typ string, body []byte, typ2 string, body2 []byte, at int) {
		if at < 0 {
			at = -at
		}
		if bytes.Equal(bom.PAE(typ, body), bom.PAE(typ2, body2)) && (typ != typ2 || !bytes.Equal(body, body2)) {
			t.Fatalf("the encodings of (%q, %q) and (%q, %q) are equal", typ, body, typ2, body2)
		}
		env, err := bom.Sign(owner, typ, body)
		if err != nil {
			t.Fatal(err)
		}
		if res := env.Verify([]ed25519.PublicKey{ownerPub}); len(res) != 1 || res[0].Err != nil {
			t.Fatalf("a signed envelope does not verify: %+v", res)
		}
		if got, err := env.Body(); err != nil || !bytes.Equal(got, body) {
			t.Fatalf("body %q (%v), want %q", got, err, body)
		}
		if res := env.Verify([]ed25519.PublicKey{strangerPub}); res[0].Err == nil {
			t.Fatal("an envelope verifies with a key that did not sign it")
		}
		changed := *env
		changed.PayloadType = typ + "x"
		if res := changed.Verify([]ed25519.PublicKey{ownerPub}); res[0].Err == nil {
			t.Fatal("an envelope verifies after its payload type changed")
		}
		changed = *env
		changed.Payload = base64.StdEncoding.EncodeToString(append(append([]byte(nil), body...), 'x'))
		if res := changed.Verify([]ed25519.PublicKey{ownerPub}); res[0].Err == nil {
			t.Fatal("an envelope verifies after its payload changed")
		}
		raw, err := base64.StdEncoding.DecodeString(env.Signatures[0].Sig)
		if err != nil {
			t.Fatal(err)
		}
		changed = *env
		changed.Signatures = []bom.Signature{{KeyID: env.Signatures[0].KeyID, Sig: base64.StdEncoding.EncodeToString(flip(raw, at))}}
		if res := changed.Verify([]ed25519.PublicKey{ownerPub}); res[0].Err == nil {
			t.Fatal("an envelope verifies after its signature changed")
		}
		if typ == "" || len(body) == 0 || !utf8.ValidString(typ) {
			// ParseEnvelope refuses an envelope with no type or no payload, and JSON
			// cannot carry a payload type that is not UTF-8 as it was signed.
			return
		}
		if out, err := env.Marshal(); err != nil {
			t.Fatal(err)
		} else if again, err := bom.ParseEnvelope(out); err != nil || again.Verify([]ed25519.PublicKey{ownerPub})[0].Err != nil {
			t.Fatalf("an envelope does not survive writing and reading: %v", err)
		}
	})
}

// FuzzEvaluate: for any file, Evaluate never panics and never calls a BOM
// "ok", "drifted" or "not-compared" (every status but "invalid") unless a
// trusted key signed the envelope (checked by a second implementation); with
// no trusted key, or the wrong one, every file is "invalid". The seeds are
// the golden signed BOM, changed copies of it, and the unsigned BOM.
func FuzzEvaluate(f *testing.F) {
	owner, stranger := fuzzKey(0), fuzzKey(0x40)
	ownerPub, strangerPub := owner.Public().(ed25519.PublicKey), stranger.Public().(ed25519.PublicKey)
	golden := readSeed(f, "claude-code.dsse.json")
	f.Add(golden, "build-1")
	f.Add(flip(golden, 900), "")
	f.Add(readSeed(f, "claude-code.bom.json"), "build-1")
	env, err := bom.ParseEnvelope(golden)
	if err != nil {
		f.Fatal(err)
	}
	if body, err := env.Body(); err == nil {
		if resigned, err := bom.Sign(stranger, bom.PayloadType, body); err == nil {
			out, _ := json.Marshal(resigned)
			f.Add(out, "elsewhere")
		}
	}
	f.Fuzz(func(t *testing.T, data []byte, device string) {
		cur := &inventory.Inventory{Device: device, OS: "linux"}
		for _, trusted := range [][]ed25519.PublicKey{nil, {strangerPub}, {ownerPub}} {
			e := bom.Evaluate("fuzz.json", data, trusted, cur)
			switch e.Status {
			case bom.StatusInvalid:
				continue
			case bom.StatusOK, bom.StatusDrifted, bom.StatusSkipped:
			default:
				t.Fatalf("status %q", e.Status)
			}
			ok := false
			for _, k := range trusted {
				ok = ok || signedBy(data, k)
			}
			if !ok {
				t.Fatalf("status %q for a BOM no trusted key signed (%d keys): %s", e.Status, len(trusted), data)
			}
		}
		s := bom.Summarize([]bom.Entry{bom.Evaluate("a", data, []ed25519.PublicKey{ownerPub}, cur)})
		if s.Attention() < 0 {
			t.Fatal("negative attention")
		}
	})
}

// FuzzStatement: for any payload, ParseStatement, Document, ParseDocument,
// Digest and Compare never panic; a statement it accepts is an in-toto
// Statement v1 for a CycloneDX BOM with a subject, each with a lowercase
// SHA-256, and the digest of a BOM does not change when it is canonicalized
// again.
func FuzzStatement(f *testing.F) {
	golden := readSeed(f, "claude-code.dsse.json")
	if env, err := bom.ParseEnvelope(golden); err == nil {
		if body, err := env.Body(); err == nil {
			f.Add(body)
		}
	}
	f.Add(readSeed(f, "claude-code.bom.json"))
	f.Add(readSeed(f, "codex.bom.json"))
	f.Add([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"` + strings.Repeat("a", 64) + `"}}],"predicateType":"https://cyclonedx.org/bom","predicate":{"bomFormat":"CycloneDX"}}`))
	f.Add([]byte(`{"_type":"x"}`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		cur := &inventory.Inventory{Device: "build-1", OS: "linux"}
		if doc, err := bom.ParseDocument(data); err == nil {
			_ = doc.Harness()
			_ = doc.Model()
			_ = doc.Compare(cur)
			_ = doc.Inventory()
			if _, err := doc.Marshal(); err != nil {
				t.Fatalf("a BOM that parsed does not marshal: %v", err)
			}
		}
		st, err := bom.ParseStatement(data)
		if err != nil {
			return
		}
		if st.Type != bom.StatementType || st.PredicateType != bom.PredicateType || len(st.Subject) == 0 {
			t.Fatalf("accepted statement %+v", st)
		}
		for _, s := range st.Subject {
			if s.Name == "" || len(s.Digest["sha256"]) != 64 || strings.ToLower(s.Digest["sha256"]) != s.Digest["sha256"] {
				t.Fatalf("accepted subject %+v", s)
			}
		}
		if doc, err := st.Document(); err == nil {
			_ = doc.Compare(cur)
			if d, err := bom.Digest(st.Predicate); err == nil {
				if again, err := bom.Digest(append(append([]byte(" "), st.Predicate...), '\n')); err != nil || again != d {
					t.Fatalf("the digest of a BOM depends on white space: %v %v (%v)", d, again, err)
				}
				if h := bom.DigestHex(d); len(h) != 64 && h != "" {
					t.Fatalf("hex digest %q", h)
				}
			}
		}
	})
}
