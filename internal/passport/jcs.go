package passport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Canonicalize returns the JSON Canonicalization Scheme (RFC 8785) form of a
// JSON document: no insignificant white space, object members sorted by the
// UTF-16 code units of their names, strings escaped the way ECMAScript's
// JSON.stringify does.
//
// Numbers are limited to integers a JSON consumer reads exactly (magnitude up
// to 2^53-1); any other number is refused, as the agent passport draft asks of
// a canonicalizer. CanonicalizeNumbers formats every number the way RFC 8785
// does.
func Canonicalize(doc []byte) ([]byte, error) {
	return canonicalize(doc, false)
}

// CanonicalizeNumbers returns the RFC 8785 form of a JSON document including its
// non-integer numbers: each number is read as an IEEE 754 double and written the
// way ECMAScript's Number-to-string conversion does (shortest digits that read
// back to the same double, exponent only below 1e-6 and from 1e21). Integers
// above 2^53-1 are rounded to the double a JSON consumer reads, which is what
// RFC 8785 specifies; a number outside the double range is refused. A2A Agent
// Cards use this form; the passport and the attestation statements use
// Canonicalize.
func CanonicalizeNumbers(doc []byte) ([]byte, error) {
	return canonicalize(doc, true)
}

func canonicalize(doc []byte, ecma bool) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("not JSON: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("not JSON: data after the first value")
	}
	var b bytes.Buffer
	if err := writeJCS(&b, v, ecma); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

const maxSafeInt = 1<<53 - 1

func writeJCS(b *bytes.Buffer, v any, ecma bool) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case json.Number:
		if ecma {
			f, err := strconv.ParseFloat(x.String(), 64)
			if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
				return fmt.Errorf("number %s: outside the range of an IEEE 754 double", x)
			}
			b.WriteString(formatECMANumber(f))
			return nil
		}
		n, err := strconv.ParseInt(x.String(), 10, 64)
		if err != nil {
			f, ferr := strconv.ParseFloat(x.String(), 64)
			if ferr != nil || f != math.Trunc(f) || math.Abs(f) > maxSafeInt {
				return fmt.Errorf("number %s: only integers up to 2^53-1 can be canonicalized", x)
			}
			n = int64(f)
		}
		if n > maxSafeInt || n < -maxSafeInt {
			return fmt.Errorf("number %s: only integers up to 2^53-1 can be canonicalized", x)
		}
		b.WriteString(strconv.FormatInt(n, 10))
	case string:
		writeJCSString(b, x)
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := writeJCS(b, e, ecma); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCSString(b, k)
			b.WriteByte(':')
			if err := writeJCS(b, x[k], ecma); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON value %T", v)
	}
	return nil
}

// lessUTF16 orders strings by their UTF-16 code units, as RFC 8785 sorts
// member names. It differs from byte order only for characters above U+FFFF
// against characters between U+E000 and U+FFFF.
func lessUTF16(a, b string) bool {
	ua, ub := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(ua) && i < len(ub); i++ {
		if ua[i] != ub[i] {
			return ua[i] < ub[i]
		}
	}
	return len(ua) < len(ub)
}

// writeJCSString writes s as ECMAScript's JSON.stringify does: the escapes
// \" \\ \b \f \n \r \t, \u00xx in lowercase hex for the other control
// characters, and everything else as UTF-8.
func writeJCSString(b *bytes.Buffer, s string) {
	const hex = "0123456789abcdef"
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20:
			b.WriteString(`\u00`)
			b.WriteByte(hex[r>>4])
			b.WriteByte(hex[r&15])
		case r == utf8.RuneError && size == 1:
			b.WriteString(`�`)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	b.WriteByte('"')
}

// formatECMANumber writes f as ECMAScript's Number::toString does (ECMA-262
// section 6.1.6.1.20, which RFC 8785 section 3.2.2.3 adopts): with k the number of
// shortest round-trip digits and n the decimal exponent such that the value is
// 0.digits x 10^n, the digits are written in plain form for -6 < n <= 21 and in
// exponent form otherwise. -0 is "0". f must be finite.
func formatECMANumber(f float64) string {
	if f == 0 {
		return "0"
	}
	var out []byte
	if f < 0 {
		out = append(out, '-')
		f = -f
	}
	// 'e' with precision -1 gives the shortest digits that round-trip: d.ddde+XX.
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, exp, _ := strings.Cut(e, "e")
	digits := strings.Replace(mant, ".", "", 1)
	x, _ := strconv.Atoi(exp)
	k, n := len(digits), x+1
	switch {
	case k <= n && n <= 21:
		out = append(out, digits...)
		out = append(out, strings.Repeat("0", n-k)...)
	case 0 < n && n <= 21:
		out = append(out, digits[:n]...)
		out = append(out, '.')
		out = append(out, digits[n:]...)
	case -6 < n && n <= 0:
		out = append(out, "0."...)
		out = append(out, strings.Repeat("0", -n)...)
		out = append(out, digits...)
	default:
		out = append(out, digits[0])
		if k > 1 {
			out = append(out, '.')
			out = append(out, digits[1:]...)
		}
		out = append(out, 'e')
		if n-1 < 0 {
			out = append(out, '-')
		} else {
			out = append(out, '+')
		}
		out = strconv.AppendInt(out, int64(abs(n-1)), 10)
	}
	return string(out)
}

func abs(i int) int {
	if i < 0 {
		return -i
	}
	return i
}
