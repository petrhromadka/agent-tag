package statuslist

import (
	"bytes"
	"compress/zlib"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

type vector struct {
	Name     string           `json:"name"`
	Bits     int              `json:"bits"`
	Size     int              `json:"size"`
	Statuses map[string]uint8 `json:"statuses"`
	LST      string           `json:"lst"`
	Source   string           `json:"source"`
}

// The draft's section 4.1 examples: the byte arrays, the compressed arrays in
// hex, and the JSON "lst" values.
func TestDraftSection4Examples(t *testing.T) {
	cases := []struct {
		name       string
		bits       int
		statuses   []uint8
		bytes      string
		compressed string
		lst        string
	}{
		{"1 bit, 16 tokens", 1, []uint8{1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1}, "b9a3", "78dadbb918000217015d", "eNrbuRgAAhcBXQ"},
		{"2 bits, 12 tokens", 2, []uint8{1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3}, "c944f9", "78da3be9f2130003df0207", "eNo76fITAAPfAgc"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l, err := NewList(c.bits, len(c.statuses))
			if err != nil {
				t.Fatal(err)
			}
			for i, v := range c.statuses {
				if err := l.Set(int64(i), v); err != nil {
					t.Fatal(err)
				}
			}
			if got := hex.EncodeToString(l.Bytes()); got != c.bytes {
				t.Fatalf("byte array %s, draft says %s", got, c.bytes)
			}
			// The compressed form is not unique (the draft's encoder and Go's
			// differ), so the draft's lst must decode to the array, and so
			// must this encoder's output.
			lst, err := l.Encode()
			if err != nil {
				t.Fatal(err)
			}
			if mine, err := Decode(c.bits, lst); err != nil || hex.EncodeToString(mine.Bytes()) != c.bytes {
				t.Fatalf("this encoder's lst %s does not decode to %s: %v", lst, c.bytes, err)
			}
			// The draft's own compressed bytes decode to the same array.
			raw, _ := hex.DecodeString(c.compressed)
			r, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			var plain bytes.Buffer
			if _, err := plain.ReadFrom(r); err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(plain.Bytes()) != c.bytes {
				t.Fatalf("draft compressed array does not decompress to %s", c.bytes)
			}
			d, err := Decode(c.bits, c.lst)
			if err != nil {
				t.Fatal(err)
			}
			for i, want := range c.statuses {
				if got, err := d.Get(int64(i)); err != nil || got != want {
					t.Errorf("status[%d] = %d, %v; want %d", i, got, err, want)
				}
			}
		})
	}
}

// Appendix C of the draft: four lists of 2^20 entries with 11 to 256 entries
// set. The compressed form is not unique, so the test decodes the draft's lst
// and checks every entry, then round trips it through this encoder.
func TestDraftAppendixCVectors(t *testing.T) {
	data, err := os.ReadFile("testdata/draft21-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatal(err)
	}
	if len(vs) != 4 {
		t.Fatalf("%d vectors, want the draft's 4", len(vs))
	}
	for _, v := range vs {
		t.Run(v.Name, func(t *testing.T) {
			l, err := Decode(v.Bits, v.LST)
			if err != nil {
				t.Fatal(err)
			}
			if l.Len() != v.Size {
				t.Fatalf("%d entries, the draft says %d", l.Len(), v.Size)
			}
			want := map[int64]uint8{}
			for k, s := range v.Statuses {
				i, _ := strconv.ParseInt(k, 10, 64)
				want[i] = s
			}
			if len(want) == 0 {
				t.Fatal("no statuses in the vector")
			}
			set := 0
			for i := range int64(l.Len()) {
				got, _ := l.Get(i)
				if got != want[i] {
					t.Fatalf("status[%d] = %#x, the draft says %#x", i, got, want[i])
				}
				if got != 0 {
					set++
				}
			}
			// Build the same list from the statuses: the arrays are equal.
			b, _ := NewList(v.Bits, v.Size)
			for i, s := range want {
				if err := b.Set(i, s); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(b.Bytes(), l.Bytes()) {
				t.Fatal("a list built from the vector's statuses differs from the decoded one")
			}
			lst, err := b.Encode()
			if err != nil {
				t.Fatal(err)
			}
			again, err := Decode(v.Bits, lst)
			if err != nil || !bytes.Equal(again.Bytes(), l.Bytes()) {
				t.Fatalf("round trip failed: %v", err)
			}
			if _, err := l.Get(int64(v.Size)); !errors.Is(err, ErrOutOfRange) {
				t.Fatalf("an index past the end must be refused, got %v", err)
			}
			t.Logf("%d entries set, lst %d bytes (draft) and %d bytes (this encoder)", set, len(v.LST), len(lst))
		})
	}
}

// A list of 100,000 entries stays small: a few hundred bytes when nothing is
// revoked, a few kilobytes with a realistic number of random revocations.
func TestListSize(t *testing.T) {
	l, err := NewList(1, 100000)
	if err != nil {
		t.Fatal(err)
	}
	empty, _ := l.Encode()
	if len(empty) > 256 {
		t.Errorf("an empty 100,000 entry list encodes to %d bytes", len(empty))
	}
	for range 500 {
		n, _ := rand.Int(rand.Reader, big.NewInt(100000))
		_ = l.Set(n.Int64(), Invalid)
	}
	full, _ := l.Encode()
	if len(full) > 4096 {
		t.Errorf("100,000 entries with 500 random revocations encode to %d bytes, want under 4 KiB", len(full))
	}
	t.Logf("100,000 entries: %d bytes empty, %d bytes with %d revoked", len(empty), len(full), l.Count())

	// The size of a new agent-tag list (DefaultSize) with a thousand revoked
	// tags, which is what docs/spec.md section 5.1 quotes.
	d, _ := NewList(1, DefaultSize)
	e0, _ := d.Encode()
	for range 1000 {
		n, _ := rand.Int(rand.Reader, big.NewInt(DefaultSize))
		_ = d.Set(n.Int64(), Invalid)
	}
	e1, _ := d.Encode()
	if len(e0) > 100 || len(e1) > 4096 {
		t.Errorf("a new list of %d entries encodes to %d bytes, with 1000 revoked to %d", DefaultSize, len(e0), len(e1))
	}
	t.Logf("%d entries: %d bytes empty, %d bytes with %d revoked", DefaultSize, len(e0), len(e1), d.Count())
}

func TestBitOperations(t *testing.T) {
	for _, bits := range []int{1, 2, 4, 8} {
		l, _ := NewList(bits, 100)
		top := l.MaxValue()
		for i := range int64(l.Len()) {
			if err := l.Set(i, uint8(i)&top); err != nil {
				t.Fatal(err)
			}
		}
		for i := range int64(l.Len()) {
			if got, _ := l.Get(i); got != uint8(i)&top {
				t.Fatalf("bits %d: status[%d] = %d", bits, i, got)
			}
		}
		if bits < 8 && l.Set(0, top+1) == nil {
			t.Errorf("bits %d: a value that does not fit must be refused", bits)
		}
	}
	l, _ := NewList(1, 64)
	_ = l.Set(10, Invalid)
	_ = l.Set(11, Invalid)
	_ = l.Set(10, Valid)
	for i := range int64(64) {
		want := Valid
		if i == 11 {
			want = Invalid
		}
		if got, _ := l.Get(i); got != want {
			t.Fatalf("status[%d] = %d, want %d: flipping one bit must touch only that entry", i, got, want)
		}
	}
	if err := l.Widen(2); err != nil {
		t.Fatal(err)
	}
	if got, _ := l.Get(11); got != Invalid {
		t.Fatalf("widening lost a status: %d", got)
	}
	if err := l.Set(12, Suspended); err != nil {
		t.Fatal(err)
	}
	if l.Widen(1) == nil {
		t.Error("a list must not be narrowed")
	}
}

func TestDecodeRefusesBadInput(t *testing.T) {
	if _, err := Decode(3, "eNrbuRgAAhcBXQ"); !errors.Is(err, ErrBadList) {
		t.Errorf("bits 3: %v", err)
	}
	if _, err := Decode(1, "!!!"); !errors.Is(err, ErrBadList) {
		t.Errorf("not base64url: %v", err)
	}
	if _, err := Decode(1, "AAAA"); !errors.Is(err, ErrBadList) {
		t.Errorf("not zlib: %v", err)
	}
	// A "zip bomb": 64 MiB of zeros compresses to about 64 KiB.
	var buf bytes.Buffer
	w, _ := zlib.NewWriterLevel(&buf, zlib.BestCompression)
	zeros := make([]byte, 1<<20)
	for range 64 {
		_, _ = w.Write(zeros)
	}
	w.Close()
	if _, err := Decode(1, b64.EncodeToString(buf.Bytes())); !errors.Is(err, ErrBadList) {
		t.Errorf("a list that decompresses past the limit must be refused: %v", err)
	}
}

func newKey(t *testing.T) (ed25519.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestTokenRoundTrip(t *testing.T) {
	priv, pub := newKey(t)
	l, _ := NewList(1, 1000)
	_ = l.Set(412, Invalid)
	now := time.Now()
	c, err := Make("https://example.com/statuslists/1", l, now, 12*time.Hour, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := Sign(priv, "0123456789abcdef0123456789abcdef", c)
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !p.VerifySignature(pub) {
		t.Fatal("signature does not verify")
	}
	other, _ := newKey(t)
	if p.VerifySignature(other.Public().(ed25519.PublicKey)) {
		t.Fatal("verifies with the wrong key")
	}
	if p.Sub != "https://example.com/statuslists/1" || p.TTL != 43200 || p.Seq() != 3 || p.Exp != 0 {
		t.Errorf("claims: %+v", p.Claims)
	}
	if v, err := p.Get(412); err != nil || v != Invalid {
		t.Errorf("status[412] = %d, %v", v, err)
	}
	if v, _ := p.Get(413); v != Valid {
		t.Errorf("status[413] = %d", v)
	}
	// The header carries the media type of a Status List Token.
	hraw, _ := b64.DecodeString(strings.Split(tok, ".")[0])
	if string(hraw) != `{"alg":"EdDSA","typ":"statuslist+jwt","kid":"0123456789abcdef0123456789abcdef"}` {
		t.Errorf("header %s", hraw)
	}
	// Tampering with the list breaks the signature.
	parts := strings.Split(tok, ".")
	body, _ := b64.DecodeString(parts[1])
	body = bytes.Replace(body, []byte(`"bits":1`), []byte(`"bits":2`), 1)
	forged, err := Parse(parts[0] + "." + b64.EncodeToString(body) + "." + parts[2])
	if err == nil && forged.VerifySignature(pub) {
		t.Fatal("a forged payload verifies")
	}
}

// The example response of draft section 8.2 is signed with ES256; its payload
// is the claim set this package reads, and the token is refused for its alg.
func TestDraftExampleToken(t *testing.T) {
	jws := "eyJhbGciOiJFUzI1NiIsImtpZCI6IjEyIiwidHlwIjoic3RhdHVzbGlzdCtqd3QifQ." +
		"eyJleHAiOjIyOTE3MjAxNzAsImlhdCI6MTY4NjkyMDE3MCwiaXNzIjoiaHR0cHM6Ly9leGFtcGxlLmNvbSIsInN0YXR1c19saXN0Ijp7ImJpdHMiOjEsImxzdCI6ImVOcmJ1UmdBQWhjQlhRIn0sInN1YiI6Imh0dHBzOi8vZXhhbXBsZS5jb20vc3RhdHVzbGlzdHMvMSIsInR0bCI6NDMyMDB9." +
		"2lKUUNG503R9htu4aHAYi7vjmr3sgApbfoDvPrl65N3URUO1EYqqQl45Jfzd-Av4QzlKa3oVALpLwOEUOq-U_g"
	if _, err := Parse(jws); !errors.Is(err, ErrBadList) || !strings.Contains(err.Error(), "ES256") {
		t.Fatalf("an ES256 list must be refused as unsupported: %v", err)
	}
	body, _ := b64.DecodeString(strings.Split(jws, ".")[1])
	var c Claims
	if err := json.Unmarshal(body, &c); err != nil {
		t.Fatal(err)
	}
	if c.Sub != "https://example.com/statuslists/1" || c.Iat != 1686920170 || c.Exp != 2291720170 || c.TTL != 43200 {
		t.Errorf("claims %+v", c)
	}
	l, err := Decode(c.StatusList.Bits, c.StatusList.LST)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(l.Bytes()) != "b9a3" {
		t.Errorf("array %x", l.Bytes())
	}
}

func TestParseRefusals(t *testing.T) {
	priv, _ := newKey(t)
	l, _ := NewList(1, 8)
	good, _ := Make("urn:example:list", l, time.Now(), 0, 0, 1)
	tok, _ := Sign(priv, "k", good)
	parts := strings.Split(tok, ".")
	forgeHeader := func(h string) string {
		return b64.EncodeToString([]byte(h)) + "." + parts[1] + "." + parts[2]
	}
	for name, token := range map[string]string{
		"wrong typ":     forgeHeader(`{"alg":"EdDSA","typ":"JWT","kid":"k"}`),
		"wrong alg":     forgeHeader(`{"alg":"none","typ":"statuslist+jwt","kid":"k"}`),
		"crit":          forgeHeader(`{"alg":"EdDSA","typ":"statuslist+jwt","kid":"k","crit":["x"],"x":1}`),
		"two parts":     parts[0] + "." + parts[1],
		"not base64":    "!." + parts[1] + "." + parts[2],
		"short sig":     parts[0] + "." + parts[1] + "." + b64.EncodeToString([]byte("x")),
		"empty":         "",
		"payload text":  parts[0] + "." + b64.EncodeToString([]byte("nope")) + "." + parts[2],
		"missing claim": parts[0] + "." + b64.EncodeToString([]byte(`{"sub":"urn:x:y"}`)) + "." + parts[2],
	} {
		if _, err := Parse(token); !errors.Is(err, ErrBadList) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestLookup(t *testing.T) {
	priv, _ := newKey(t)
	const kid, uri = "0123456789abcdef0123456789abcdef", "urn:agent-tag:status-list:test"
	l, _ := NewList(1, 100)
	_ = l.Set(7, Invalid)
	now := time.Now()
	mk := func(seq int64, exp time.Duration) *Token {
		c, _ := Make(uri, l, now, 0, exp, seq)
		tok, _ := Sign(priv, kid, c)
		p, err := Parse(tok)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	ls := Lists{mk(1, 0)}
	cases := []struct {
		kid   string
		ref   Ref
		found bool
		value uint8
		err   bool
	}{
		{kid, Ref{7, uri}, true, Invalid, false},
		{kid, Ref{8, uri}, true, Valid, false},
		{kid, Ref{104, uri}, true, 0, true},
		{kid, Ref{7, "urn:other"}, false, 0, false},
		{"ffffffffffffffffffffffffffffffff", Ref{7, uri}, false, 0, false},
	}
	for _, c := range cases {
		r, err := ls.Lookup(c.kid, c.ref, now)
		if (err != nil) != c.err || r.Found != c.found || r.Value != c.value {
			t.Errorf("%+v: found %v value %d err %v", c.ref, r.Found, r.Value, err)
		}
	}
	if _, err := (Lists{mk(1, time.Hour)}).Lookup(kid, Ref{7, uri}, now.Add(2*time.Hour)); err == nil {
		t.Error("an expired list must be refused")
	}
}

func TestClaim(t *testing.T) {
	c := NewClaim("https://example.com/statuslists/1", 412)
	b, _ := json.Marshal(c)
	if string(b) != `{"status_list":{"idx":412,"uri":"https://example.com/statuslists/1"}}` {
		t.Errorf("claim %s", b)
	}
	if _, err := ParseClaim(b); err != nil {
		t.Error(err)
	}
	for _, bad := range []string{`{}`, `{"status_list":{"idx":-1,"uri":"urn:x:y"}}`, `{"status_list":{"idx":1,"uri":"no scheme"}}`,
		`{"status_list":{"idx":1,"uri":"https://x.example/#f"}}`, `[]`} {
		if _, err := ParseClaim(json.RawMessage(bad)); err == nil {
			t.Errorf("%s must be refused", bad)
		}
	}
}
