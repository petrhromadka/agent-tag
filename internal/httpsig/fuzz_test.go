package httpsig

import (
	"crypto/ed25519"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// Native Go fuzz tests (docs/quality.md#fuzzing). `go test` runs every seed below as an
// ordinary test case; `scripts/fuzz.sh` and the fuzz workflow mutate them. A failure the fuzzer
// finds is written to testdata/fuzz/<name>/ and then runs on every `go test`: commit it with the fix.

// FuzzParseSignature feeds arbitrary Signature-Input and Signature fields to Parse, the entry point
// that sees what a client sends to the gateway. It must not panic, and what it accepts must be
// well formed and must survive the round trip through the serializer unchanged.
func FuzzParseSignature(f *testing.F) {
	f.Add(vecSignatureInput, vecSignature, Label)
	f.Add(`sig1=("@method");created=1;keyid="k"`, `sig1=:`+strings.Repeat("A", 86)+`==:`, "sig1")
	f.Add(`a=("@method"), b=("@target-uri")`, `a=:`+strings.Repeat("A", 86)+`==:`, "b")
	f.Add(`agent-tag=("@method" "x-a";sf);created=1`, vecSignature, Label)
	f.Add(`agent-tag=(`, `agent-tag=:`, Label)
	f.Add("", "", "")
	f.Fuzz(func(t *testing.T, input, signature, label string) {
		h := http.Header{}
		h.Add("Signature-Input", input)
		h.Add("Signature", signature)
		s, err := Parse(h, label)
		if err != nil {
			if s != nil {
				t.Fatalf("Parse returned both a signature and the error %v", err)
			}
			return
		}
		if len(s.Value) != ed25519.SignatureSize {
			t.Fatalf("accepted a signature of %d bytes", len(s.Value))
		}
		if err := checkComponents(s.Components); err != nil {
			t.Fatalf("accepted components that checkComponents refuses: %v", err)
		}
		// The parameters as received, serialized again, must parse back to the same inner list:
		// Verify rebuilds the signature base from them.
		members, err := parseSFDictionary("x=" + s.sigParams)
		if err != nil {
			t.Fatalf("the serialized parameters %q do not parse: %v", s.sigParams, err)
		}
		in, _ := parseField(h, "Signature-Input")
		first, ok := findMember(in, label)
		if len(members) != 1 || !ok || !reflect.DeepEqual(members[0].list, first.list) || !reflect.DeepEqual(members[0].params, first.params) {
			t.Fatalf("the parameters change in the round trip:\n in  %q\n out %q", input, s.sigParams)
		}
		// Verifying against a message must give an answer, whatever the fields said.
		_ = s.Verify(Message{Method: "POST", TargetURI: vecURL, Header: h}, seeded(0x60).Public().(ed25519.PublicKey))
	})
}

// FuzzCheckContentDigest feeds arbitrary Content-Digest fields and bodies to CheckContentDigest.
func FuzzCheckContentDigest(f *testing.F) {
	f.Add(vecDigest, []byte(vecBody))
	f.Add(ContentDigest(nil), []byte(nil))
	f.Add("sha-256=:AAAA:, sha-512=:AAAA:", []byte("x"))
	f.Add("sha-256=:", []byte("x"))
	f.Add("sha-256=(:AAAA:)", []byte("x"))
	f.Add("", []byte("x"))
	f.Fuzz(func(t *testing.T, field string, body []byte) {
		err := CheckContentDigest(field, body)
		// The digest of the body itself is always accepted, and a field that carries no sha-256
		// member never is.
		if own := ContentDigest(body); CheckContentDigest(own, body) != nil {
			t.Fatalf("the digest %q of the body is refused", own)
		}
		if err == nil && !strings.Contains(field, "sha-256") {
			t.Fatalf("accepted %q without a sha-256 member", field)
		}
	})
}

// FuzzSignVerify signs arbitrary messages and checks that what Sign emits, Parse reads and Verify
// accepts: the sender and the gateway must agree on the signature base for any method, target and
// header value that Sign takes.
func FuzzSignVerify(f *testing.F) {
	f.Add("POST", vecURL, vecBody, "")
	f.Add("GET", "http://127.0.0.1:8080/", "", "")
	f.Add("post", "https://Example.COM:443/a%2Fb?x=1&y=%20", "{}", " padded value ")
	f.Add("POST", "https://h/p", "a\nb", "two\r\nlines")
	f.Fuzz(func(t *testing.T, method, target, body, extra string) {
		key := seeded(0x60)
		h := http.Header{}
		h.Set("Content-Digest", ContentDigest([]byte(body)))
		h.Set("X-Extra", extra)
		m := Message{Method: method, TargetURI: target, Header: h}
		p := Params{Created: 1800000200, Nonce: vecNonce, KeyID: "k", Alg: Alg, Tag: ProofTag}
		components := append(append([]string{}, Components...), "x-extra")
		input, sig, err := Sign(m, Label, components, p, key)
		if err != nil {
			return // a message that cannot be signed is refused, never signed wrongly
		}
		h.Set("Signature-Input", input)
		h.Set("Signature", sig)
		s, err := Parse(h, Label)
		if err != nil {
			t.Fatalf("Parse refuses what Sign produced: %v\n%s\n%s", err, input, sig)
		}
		if err := s.Verify(m, key.Public().(ed25519.PublicKey)); err != nil {
			t.Fatalf("Verify refuses what Sign produced: %v\n%s\n%s", err, input, sig)
		}
	})
}
