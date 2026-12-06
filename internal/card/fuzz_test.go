package card

import (
	"bytes"
	"crypto/ed25519"
	"os"
	"testing"
)

// FuzzCardSign: for any input that Parse accepts and Payload canonicalizes, signing and adding the
// signature never changes what is signed, the result parses again, and the signature verifies
// with the key that made it and with no other.
func FuzzCardSign(f *testing.F) {
	for _, name := range []string{"a2a-card.json", "spec-card.json"} {
		data, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"name":"a","signatures":[{"protected":"x","signature":"y"}]}`))
	f.Add([]byte("{\n\t\"name\": \"é\",\r\n\t\"n\": 12}\n"))
	f.Add([]byte(`{"a":{"b":[1,2,{"c":null}]},"signatures":[],"z":" "}`))
	owner := seedKey()
	pub := owner.Public().(ed25519.PublicKey)
	other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data)
		if err != nil {
			return
		}
		before, err := d.Payload()
		if err != nil {
			return
		}
		sig, err := Sign(d, owner, "kid", "")
		if err != nil {
			t.Fatal(err)
		}
		signed, err := d.WithSignature(sig)
		if err != nil {
			t.Fatalf("WithSignature of %q: %v", data, err)
		}
		d2, err := Parse(signed)
		if err != nil {
			t.Fatalf("the signed card does not parse: %v\n%q\nfrom %q", err, signed, data)
		}
		after, err := d2.Payload()
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("adding the signature changed the payload: %q then %q, %v", before, after, err)
		}
		if d2.Name != d.Name || d2.Org != d.Org {
			t.Fatalf("name or provider changed: %q %q -> %q %q", d.Name, d.Org, d2.Name, d2.Org)
		}
		res := d2.Verify(func(string) (ed25519.PublicKey, bool) { return pub, true })
		if len(res) == 0 || res[len(res)-1].Err != nil {
			t.Fatalf("the signature does not verify: %+v", res)
		}
		res = d2.Verify(func(string) (ed25519.PublicKey, bool) { return other, true })
		if len(res) == 0 || res[len(res)-1].Err == nil {
			t.Fatal("the signature verifies with another key")
		}
	})
}

// FuzzSigAgent: a card that Build writes always validates, and CheckSigAgent never panics on the
// bytes it is given.
func FuzzSigAgent(f *testing.F) {
	f.Add("https://agents.example.com/bot", "Example Bot", "mailto:a@example.com", "search", "fetcher")
	f.Add("https://a.example/.well-known/signature-agent-card", "é\"\\<>", "tel:+1", "x\ny", "crawler")
	f.Add("http://a.example/b", "", "", "", "")
	f.Fuzz(func(t *testing.T, id, name, contact, purpose, trigger string) {
		c := SigAgent{ClientID: id, ClientName: name, Contacts: []string{contact}, JWKSURI: "https://a.example/.well-known/http-message-signatures-directory",
			WebBotAuth: WebBotAuth{Purpose: purpose, Trigger: trigger}}
		built, err := c.Build()
		if err != nil {
			CheckSigAgent([]byte(id), id)
			return
		}
		if problems, _ := CheckSigAgent(built, id); len(problems) > 0 {
			t.Fatalf("Build wrote a card that does not validate: %v\n%s", problems, built)
		}
	})
}

// FuzzCardVerify: Verify of any card, whatever its signatures hold, never panics, and a signature
// it accepts has a key, the EdDSA algorithm and a kid.
func FuzzCardVerify(f *testing.F) {
	card, err := os.ReadFile("testdata/a2a-card.json")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(card)
	f.Add([]byte(`{"name":"a","signatures":[{"protected":"eyJhbGciOiJub25lIn0","signature":""},{"protected":"!","signature":"!"},{}]}`))
	pub := seedKey().Public().(ed25519.PublicKey)
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := Parse(data)
		if err != nil {
			return
		}
		for _, r := range d.Verify(func(string) (ed25519.PublicKey, bool) { return pub, true }) {
			if r.Err == nil && (r.Key == nil || r.Alg != Alg || r.Kid == "") {
				t.Fatalf("accepted a signature without a key, alg or kid: %+v", r)
			}
		}
	})
}
