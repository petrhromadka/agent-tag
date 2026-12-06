package statuslist_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/statuslist"
)

var fuzzNow = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func fuzzKey(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

// vectors are the draft's test vectors (draft-ietf-oauth-status-list-21,
// appendix C).
func vectors(f *testing.F) []struct {
	Bits int    `json:"bits"`
	LST  string `json:"lst"`
} {
	f.Helper()
	data, err := os.ReadFile("testdata/draft21-vectors.json")
	if err != nil {
		f.Fatal(err)
	}
	var out []struct {
		Bits int    `json:"bits"`
		LST  string `json:"lst"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		f.Fatal(err)
	}
	return out
}

// signedToken returns a Status List Token for a small list with some entries
// set, signed by key.
func signedToken(f *testing.F, key ed25519.PrivateKey, kid string, bits int, seq int64) string {
	f.Helper()
	l, err := statuslist.NewList(bits, 64)
	if err != nil {
		f.Fatal(err)
	}
	for _, i := range []int64{3, 10, 63} {
		if err := l.Set(i, statuslist.Invalid); err != nil {
			f.Fatal(err)
		}
	}
	c, err := statuslist.Make("https://example.com/statuslists/1", l, fuzzNow.Add(-time.Hour), time.Hour, 24*time.Hour, seq)
	if err != nil {
		f.Fatal(err)
	}
	tok, err := statuslist.Sign(key, kid, c)
	if err != nil {
		f.Fatal(err)
	}
	return tok
}

// signedWith checks a token's signature without the package's code.
func signedWith(token string, pub ed25519.PublicKey) bool {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	return err == nil && ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig)
}

// FuzzDecode: for any bits and "lst" value, Decode never panics and never
// returns more than MaxBytes (a compressed bomb is refused, not expanded);
// a list it returns round-trips through Encode and Decode, answers an index
// inside it and refuses every index outside it with ErrOutOfRange, and Set
// then Get returns what was set. The seeds are the draft's vectors.
func FuzzDecode(f *testing.F) {
	for _, v := range vectors(f) {
		f.Add(v.Bits, v.LST, int64(1993), uint8(1))
	}
	f.Add(1, "eNrbuRgAAhcBXQ", int64(15), uint8(1))
	f.Add(2, "eNo76fITAAPfAgc", int64(-1), uint8(3))
	f.Add(8, "eNo76fITAAPfAgc", int64(1)<<40, uint8(255))
	f.Add(3, "AAAA", int64(0), uint8(0))
	f.Add(1, "eNrt", int64(0), uint8(0))
	f.Add(1, "", int64(0), uint8(0))
	f.Fuzz(func(t *testing.T, bits int, lst string, idx int64, v uint8) {
		l, err := statuslist.Decode(bits, lst)
		if err != nil {
			if !errors.Is(err, statuslist.ErrBadList) {
				t.Fatalf("an error that is not ErrBadList: %v", err)
			}
			return
		}
		if len(l.Bytes()) > statuslist.MaxBytes || l.Bits() != bits {
			t.Fatalf("a list of %d bytes and %d bits for %d bits", len(l.Bytes()), l.Bits(), bits)
		}
		if l.Len() <= 1<<20 {
			_ = l.Count()
		}
		inside := idx >= 0 && idx < int64(l.Len())
		got, err := l.Get(idx)
		switch {
		case inside && (err != nil || got > l.MaxValue()):
			t.Fatalf("Get(%d) of %d entries: %d, %v", idx, l.Len(), got, err)
		case !inside && !errors.Is(err, statuslist.ErrOutOfRange):
			t.Fatalf("Get(%d) of %d entries: %v", idx, l.Len(), err)
		}
		if inside && l.Len() <= 1<<22 {
			edit := bytes.Clone(l.Bytes())
			l2, err := statuslist.FromBytes(bits, edit)
			if err != nil {
				t.Fatal(err)
			}
			err = l2.Set(idx, v)
			if (v <= l2.MaxValue()) != (err == nil) {
				t.Fatalf("Set(%d, %d) in %d bits: %v", idx, v, bits, err)
			}
			if err == nil {
				if again, err := l2.Get(idx); err != nil || again != v {
					t.Fatalf("Set(%d, %d) then Get: %d, %v", idx, v, again, err)
				}
			}
		}
		if l.Len() > 1<<22 {
			return
		}
		enc, err := l.Encode()
		if err != nil {
			t.Fatal(err)
		}
		back, err := statuslist.Decode(bits, enc)
		if err != nil || !bytes.Equal(back.Bytes(), l.Bytes()) {
			t.Fatalf("a list does not survive Encode and Decode: %v", err)
		}
	})
}

// FuzzList: for any array, FromBytes, Grow, EnsureIndex and Widen never panic
// and never make a list of more than MaxBytes; a list only grows or widens, a
// widened list answers every index with the status it had, and an index no
// list can hold is refused.
func FuzzList(f *testing.F) {
	f.Add(1, []byte{0xb9, 0xa3}, 1000, 2, int64(70000))
	f.Add(2, []byte{0xc9, 0x44, 0xf9}, 5, 8, int64(1)<<31)
	f.Add(4, []byte(nil), -1, 1, int64(-1))
	f.Add(8, []byte{1, 2, 3}, 1<<30, 4, int64(1)<<62)
	f.Fuzz(func(t *testing.T, bits int, data []byte, grow, widen int, idx int64) {
		if len(data) > 1<<12 {
			t.Skip("a long array tests nothing more")
		}
		l, err := statuslist.FromBytes(bits, data)
		if err != nil {
			return
		}
		before := l.Len()
		old := make([]uint8, 0, before)
		for i := range before {
			v, _ := l.Get(int64(i))
			old = append(old, v)
		}
		if err := l.Grow(grow); err == nil && grow > before && l.Len() < grow {
			t.Fatalf("Grow(%d) left %d entries", grow, l.Len())
		}
		if l.Len() < before || len(l.Bytes()) > statuslist.MaxBytes {
			t.Fatalf("a list of %d entries is now %d entries, %d bytes", before, l.Len(), len(l.Bytes()))
		}
		if grow > 1<<16 {
			return // the rest is about a list that is small enough to walk
		}
		if err := l.EnsureIndex(idx); err == nil {
			if _, err := l.Get(idx); err != nil {
				t.Fatalf("EnsureIndex(%d) and Get: %v", idx, err)
			}
		} else if idx >= 0 && idx < 1<<16 {
			t.Fatalf("EnsureIndex(%d): %v", idx, err)
		}
		if l.Len() > 1<<22 {
			return
		}
		if err := l.Widen(widen); err == nil {
			if l.Bits() < bits || l.Len() < before {
				t.Fatalf("Widen(%d) of %d bits, %d entries: %d bits, %d entries", widen, bits, before, l.Bits(), l.Len())
			}
			for i, want := range old {
				if got, err := l.Get(int64(i)); err != nil || got != want {
					t.Fatalf("entry %d was %d and is %d after Widen (%v)", i, want, got, err)
				}
			}
		}
	})
}

// FuzzToken: for any text, Parse never panics; a token it accepts has the
// header, subject, times and list the draft asks for, and verifies with a key
// only if that key made its signature (checked by a second implementation),
// so a token whose claims were changed after signing does not verify; of a
// set of lists built only from the tokens that verify with the trusted key,
// Lookup never panics, never calls an index outside the list valid, and
// answers from a token the trusted key signed. The seeds are tokens signed
// by the trusted key, by another key, and changed copies.
func FuzzToken(f *testing.F) {
	owner, stranger := fuzzKey(0), fuzzKey(0x40)
	ownerPub := owner.Public().(ed25519.PublicKey)
	kid := "56475aa75463474c0285df5dbf2bcab7"
	good := signedToken(f, owner, kid, 2, 4)
	f.Add(good, int64(3))
	f.Add(signedToken(f, owner, kid, 1, 0), int64(63))
	f.Add(signedToken(f, stranger, kid, 1, 9), int64(10))
	flipped := []byte(good)
	flipped[len(flipped)/2] ^= 1
	f.Add(string(flipped), int64(0))
	f.Add(good[:strings.LastIndex(good, ".")+1], int64(0))
	f.Add("a.b.c", int64(-1))
	f.Add("", int64(0))
	f.Fuzz(func(t *testing.T, token string, idx int64) {
		if len(token) > 1<<20 {
			t.Skip("an input of a megabyte is not what a mutation of the seeds is for")
		}
		tok, err := statuslist.Parse(token)
		if err != nil {
			if !errors.Is(err, statuslist.ErrBadList) {
				t.Fatalf("an error that is not ErrBadList: %v", err)
			}
			return
		}
		if tok.Sub == "" || tok.Iat <= 0 || tok.Exp < 0 || tok.TTL < 0 || tok.List() == nil {
			t.Fatalf("accepted a token without its required claims: %+v", tok.Claims)
		}
		_ = tok.Seq()
		_ = tok.SignedAt()
		_ = tok.Expired(fuzzNow)
		_ = statuslist.Name(uint8(idx))
		verified := tok.VerifySignature(ownerPub)
		if verified != signedWith(token, ownerPub) {
			t.Fatalf("VerifySignature says %v of a token the second check says %v of", verified, !verified)
		}
		if tok.VerifySignature(nil) || tok.VerifySignature(ownerPub[:7]) {
			t.Fatal("a token verifies with no key")
		}
		if verified {
			parts := strings.Split(strings.TrimSpace(token), ".")
			last := "A"
			if strings.HasSuffix(parts[1], "A") {
				last = "B"
			}
			parts[1] = parts[1][:len(parts[1])-1] + last
			if again, err := statuslist.Parse(strings.Join(parts, ".")); err == nil && again.VerifySignature(ownerPub) {
				t.Fatalf("a token verifies after its claims were changed")
			}
		}
		var lists statuslist.Lists
		if verified {
			lists = append(lists, tok)
		}
		res, err := lists.Lookup(tok.KID, statuslist.Ref{Idx: idx, URI: tok.Sub}, fuzzNow)
		switch {
		case !verified:
			if res.Found {
				t.Fatal("a list that is not signed by the trusted key answered")
			}
		case err != nil:
			// An expired list, or an index outside the list: no statement is made.
			if res.Value != statuslist.Valid {
				t.Fatalf("an error and the status %d", res.Value)
			}
		case !res.Found || res.Token != tok:
			t.Fatalf("a list that verifies did not answer: %+v", res)
		case idx < 0 || idx >= int64(tok.List().Len()):
			t.Fatalf("the status %d of index %d of a list of %d entries", res.Value, idx, tok.List().Len())
		}
	})
}

// FuzzClaim: for any JSON, ParseClaim, Validate and CheckURI never panic; a
// claim they accept names a list by an absolute URI of at most 500 characters
// with no space, control character or fragment, and a non-negative index.
func FuzzClaim(f *testing.F) {
	f.Add([]byte(`{"status_list":{"idx":412,"uri":"https://example.com/statuslists/1"}}`))
	f.Add([]byte(`{"status_list":{"idx":-1,"uri":"https://example.com/#x"}}`))
	f.Add([]byte(`{"status_list":{"idx":9223372036854775807,"uri":"a:b"}}`))
	f.Add([]byte(`{"other":{}}`))
	f.Add([]byte(`[]`))
	f.Add([]byte(`{"status_list":{"idx":1,"uri":"https://example.com/a b"}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		c, err := statuslist.ParseClaim(raw)
		if err != nil {
			return
		}
		ref := c.StatusList
		if ref == nil || ref.Idx < 0 || len(ref.URI) == 0 || len(ref.URI) > 500 || strings.ContainsAny(ref.URI, " \t\r\n#\x00\x7f") {
			t.Fatalf("accepted claim %+v", c)
		}
		if err := statuslist.CheckURI(ref.URI); err != nil {
			t.Fatalf("a claim's URI is refused by CheckURI: %v", err)
		}
		if got := statuslist.NewClaim(ref.URI, ref.Idx); got.Validate() != nil {
			t.Fatalf("a new claim for an accepted reference is invalid: %v", got.Validate())
		}
	})
}
