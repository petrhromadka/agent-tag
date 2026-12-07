package passport

import (
	"math"
	"strconv"
	"testing"
)

// TestRFC8785AppendixB runs the number vectors of RFC 8785 Appendix B: an IEEE 754 bit pattern
// and the text ECMAScript writes for it.
func TestRFC8785AppendixB(t *testing.T) {
	vectors := []struct {
		bits uint64
		want string
	}{
		{0x0000000000000000, "0"},
		{0x8000000000000000, "0"},
		{0x0000000000000001, "5e-324"},
		{0x8000000000000001, "-5e-324"},
		{0x7fefffffffffffff, "1.7976931348623157e+308"},
		{0xffefffffffffffff, "-1.7976931348623157e+308"},
		{0x4340000000000000, "9007199254740992"},
		{0xc340000000000000, "-9007199254740992"},
		{0x4430000000000000, "295147905179352830000"},
		{0x44b52d02c7e14af5, "9.999999999999997e+22"},
		{0x44b52d02c7e14af6, "1e+23"},
		{0x44b52d02c7e14af7, "1.0000000000000001e+23"},
		{0x444b1ae4d6e2ef4e, "999999999999999700000"},
		{0x444b1ae4d6e2ef4f, "999999999999999900000"},
		{0x444b1ae4d6e2ef50, "1e+21"},
		{0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"},
		{0x3eb0c6f7a0b5ed8d, "0.000001"},
		{0x41b3de4355555553, "333333333.3333332"},
		{0x41b3de4355555554, "333333333.33333325"},
		{0x41b3de4355555555, "333333333.3333333"},
		{0x41b3de4355555556, "333333333.3333334"},
		{0x41b3de4355555557, "333333333.33333343"},
		{0xbecbf647612f3696, "-0.0000033333333333333333"},
		{0x43143ff3c1cb0959, "1424953923781206.2"},
	}
	for _, v := range vectors {
		f := math.Float64frombits(v.bits)
		if got := formatECMANumber(f); got != v.want {
			t.Errorf("%#016x: got %s, want %s", v.bits, got, v.want)
		}
		// The same through the document path, from the text a JSON producer writes.
		if v.bits == 0x8000000000000000 {
			continue // "-0" parses to the same double and prints "0"; covered below
		}
		doc := `{"n":` + strconv.FormatFloat(f, 'g', -1, 64) + `}`
		got, err := CanonicalizeNumbers([]byte(doc))
		if err != nil || string(got) != `{"n":`+v.want+`}` {
			t.Errorf("%#016x: canonicalized %s as %s (%v)", v.bits, doc, got, err)
		}
	}
}

func TestCanonicalizeNumbers(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`{"a":1.5e-7,"b":100}`, `{"a":1.5e-7,"b":100}`},
		{`{"a":1E2,"b":2.0,"c":-0,"d":-0.0}`, `{"a":100,"b":2,"c":0,"d":0}`},
		{`{"a":0.5,"b":[1e21,1e20,0.000001,0.0000001,123456789012345680000]}`, `{"a":0.5,"b":[1e+21,100000000000000000000,0.000001,1e-7,123456789012345680000]}`},
		{`{"a":9007199254740993}`, `{"a":9007199254740992}`},
		{`{"a":1e-400}`, `{"a":0}`},
		{`[0.1,0.2,0.30000000000000004,1.0e+2]`, `[0.1,0.2,0.30000000000000004,100]`},
	} {
		got, err := CanonicalizeNumbers([]byte(c.in))
		if err != nil || string(got) != c.want {
			t.Errorf("%s: got %s (%v), want %s", c.in, got, err, c.want)
		}
	}
	for _, bad := range []string{`{"a":1e400}`, `{"a":-1e999}`, `{"a":1} {"b":2}`, `{`} {
		if _, err := CanonicalizeNumbers([]byte(bad)); err == nil {
			t.Errorf("%q was canonicalized", bad)
		}
	}
	// The strict form of the passport is unchanged.
	if _, err := Canonicalize([]byte(`{"a":1.5e-7}`)); err == nil {
		t.Error("Canonicalize accepted a non-integer number")
	}
}
