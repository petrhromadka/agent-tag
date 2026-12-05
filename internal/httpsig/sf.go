package httpsig

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
)

// The subset of RFC 8941 (Structured Field Values for HTTP) that the
// signature fields need: dictionaries whose members are items or inner lists,
// with parameters, over the bare items integer, string, token, byte sequence
// and boolean. Parsing follows section 4.2 strictly; decimals, dates and
// display strings are valid structured fields but never occur in the fields
// this package reads, so they are rejected as unsupported.

type sfKind int

const (
	sfInteger sfKind = iota + 1
	sfString
	sfToken
	sfBytes
	sfBool
)

// sfBare is a bare item.
type sfBare struct {
	kind sfKind
	n    int64
	s    string // string or token
	b    []byte
	t    bool
}

// sfParam is one parameter; a boolean true value serializes as the bare key.
type sfParam struct {
	key string
	val sfBare
}

// sfItem is a bare item with its parameters.
type sfItem struct {
	val    sfBare
	params []sfParam
}

// sfMember is a dictionary member: an item (item) or an inner list (list and
// params).
type sfMember struct {
	key    string
	inner  bool
	item   sfItem
	list   []sfItem
	params []sfParam
}

func sfTrue() sfBare             { return sfBare{kind: sfBool, t: true} }
func sfStr(s string) sfBare      { return sfBare{kind: sfString, s: s} }
func sfInt(n int64) sfBare       { return sfBare{kind: sfInteger, n: n} }
func sfBytesOf(b []byte) sfBare  { return sfBare{kind: sfBytes, b: b} }
func isSFAlpha(c byte) bool      { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isSFDigit(c byte) bool      { return c >= '0' && c <= '9' }
func isSFLowerAlpha(c byte) bool { return c >= 'a' && c <= 'z' }
func isSFTokenChar(c byte) bool {
	return isSFAlpha(c) || isSFDigit(c) || strings.IndexByte("!#$%&'*+-.^_`|~:/", c) >= 0
}
func isSFKeyChar(c byte) bool {
	return isSFLowerAlpha(c) || isSFDigit(c) || c == '_' || c == '-' || c == '.' || c == '*'
}
func isSFKeyStart(c byte) bool { return isSFLowerAlpha(c) || c == '*' }
func isSFBase64Char(c byte) bool {
	return isSFAlpha(c) || isSFDigit(c) || c == '+' || c == '/' || c == '='
}
func sfFail(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMalformed}, a...)...)
}

// sfParser walks one field value.
type sfParser struct {
	s string
	i int
}

func (p *sfParser) eof() bool { return p.i >= len(p.s) }

func (p *sfParser) skip(set string) {
	for !p.eof() && strings.IndexByte(set, p.s[p.i]) >= 0 {
		p.i++
	}
}

// parseSFDictionary parses a Dictionary field value (RFC 8941 section 4.2.2).
// A later member with a key already seen replaces the earlier value and keeps
// its position.
func parseSFDictionary(s string) ([]sfMember, error) {
	p := &sfParser{s: s}
	p.skip(" ")
	var out []sfMember
	for !p.eof() {
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		m := sfMember{key: key}
		if !p.eof() && p.s[p.i] == '=' {
			p.i++
			if m, err = p.member(key); err != nil {
				return nil, err
			}
		} else {
			params, err := p.params()
			if err != nil {
				return nil, err
			}
			m.item = sfItem{val: sfTrue(), params: params}
		}
		out = setMember(out, m)
		p.skip(" \t")
		if p.eof() {
			return out, nil
		}
		if p.s[p.i] != ',' {
			return nil, sfFail("expected a comma at offset %d", p.i)
		}
		p.i++
		p.skip(" \t")
		if p.eof() {
			return nil, sfFail("trailing comma")
		}
	}
	return out, nil
}

func setMember(list []sfMember, m sfMember) []sfMember {
	for i := range list {
		if list[i].key == m.key {
			list[i] = m
			return list
		}
	}
	return append(list, m)
}

func setParam(list []sfParam, q sfParam) []sfParam {
	for i := range list {
		if list[i].key == q.key {
			list[i] = q
			return list
		}
	}
	return append(list, q)
}

func (p *sfParser) key() (string, error) {
	if p.eof() || !isSFKeyStart(p.s[p.i]) {
		return "", sfFail("expected a key at offset %d", p.i)
	}
	start := p.i
	for !p.eof() && isSFKeyChar(p.s[p.i]) {
		p.i++
	}
	return p.s[start:p.i], nil
}

// member parses an item or an inner list after "key=".
func (p *sfParser) member(key string) (sfMember, error) {
	if !p.eof() && p.s[p.i] == '(' {
		list, params, err := p.innerList()
		return sfMember{key: key, inner: true, list: list, params: params}, err
	}
	item, err := p.item()
	return sfMember{key: key, item: item}, err
}

func (p *sfParser) innerList() ([]sfItem, []sfParam, error) {
	p.i++ // "("
	list := []sfItem{}
	for {
		p.skip(" ")
		if p.eof() {
			return nil, nil, sfFail("unterminated inner list")
		}
		if p.s[p.i] == ')' {
			p.i++
			params, err := p.params()
			return list, params, err
		}
		item, err := p.item()
		if err != nil {
			return nil, nil, err
		}
		list = append(list, item)
		if p.eof() || (p.s[p.i] != ' ' && p.s[p.i] != ')') {
			return nil, nil, sfFail("expected a space or ) in an inner list at offset %d", p.i)
		}
	}
}

func (p *sfParser) item() (sfItem, error) {
	v, err := p.bare()
	if err != nil {
		return sfItem{}, err
	}
	params, err := p.params()
	return sfItem{val: v, params: params}, err
}

func (p *sfParser) params() ([]sfParam, error) {
	var out []sfParam
	for !p.eof() && p.s[p.i] == ';' {
		p.i++
		p.skip(" ")
		key, err := p.key()
		if err != nil {
			return nil, err
		}
		val := sfTrue()
		if !p.eof() && p.s[p.i] == '=' {
			p.i++
			if val, err = p.bare(); err != nil {
				return nil, err
			}
		}
		out = setParam(out, sfParam{key: key, val: val})
	}
	return out, nil
}

func (p *sfParser) bare() (sfBare, error) {
	if p.eof() {
		return sfBare{}, sfFail("unexpected end of field")
	}
	switch c := p.s[p.i]; {
	case c == '-' || isSFDigit(c):
		return p.number()
	case c == '"':
		return p.str()
	case isSFAlpha(c) || c == '*':
		start := p.i
		for !p.eof() && isSFTokenChar(p.s[p.i]) {
			p.i++
		}
		return sfBare{kind: sfToken, s: p.s[start:p.i]}, nil
	case c == ':':
		return p.bytes()
	case c == '?':
		if strings.HasPrefix(p.s[p.i:], "?1") {
			p.i += 2
			return sfTrue(), nil
		}
		if strings.HasPrefix(p.s[p.i:], "?0") {
			p.i += 2
			return sfBare{kind: sfBool}, nil
		}
		return sfBare{}, sfFail("invalid boolean at offset %d", p.i)
	case c == '@' || c == '%':
		return sfBare{}, sfFail("date and display string items are not supported")
	default:
		return sfBare{}, sfFail("unexpected character %q at offset %d", c, p.i)
	}
}

func (p *sfParser) number() (sfBare, error) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	digits := p.i
	for !p.eof() && isSFDigit(p.s[p.i]) {
		p.i++
	}
	n := p.i - digits
	if n == 0 {
		return sfBare{}, sfFail("a number needs digits at offset %d", start)
	}
	if !p.eof() && p.s[p.i] == '.' {
		return sfBare{}, sfFail("decimal items are not supported")
	}
	if n > 15 {
		return sfBare{}, sfFail("integer longer than 15 digits")
	}
	v, err := strconv.ParseInt(p.s[start:p.i], 10, 64)
	if err != nil {
		return sfBare{}, sfFail("integer: %v", err)
	}
	return sfInt(v), nil
}

func (p *sfParser) str() (sfBare, error) {
	p.i++ // opening quote
	var b strings.Builder
	for !p.eof() {
		c := p.s[p.i]
		p.i++
		switch {
		case c == '\\':
			if p.eof() || (p.s[p.i] != '"' && p.s[p.i] != '\\') {
				return sfBare{}, sfFail("invalid escape in a string")
			}
			b.WriteByte(p.s[p.i])
			p.i++
		case c == '"':
			return sfStr(b.String()), nil
		case c < 0x20 || c >= 0x7f:
			return sfBare{}, sfFail("invalid character in a string")
		default:
			b.WriteByte(c)
		}
	}
	return sfBare{}, sfFail("unterminated string")
}

func (p *sfParser) bytes() (sfBare, error) {
	p.i++ // opening colon
	end := strings.IndexByte(p.s[p.i:], ':')
	if end < 0 {
		return sfBare{}, sfFail("unterminated byte sequence")
	}
	enc := p.s[p.i : p.i+end]
	p.i += end + 1
	for i := 0; i < len(enc); i++ {
		if !isSFBase64Char(enc[i]) {
			return sfBare{}, sfFail("invalid character in a byte sequence")
		}
	}
	// RFC 8941 section 4.2.7: parsers should not fail on missing padding.
	b, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(enc, "=")); err != nil {
			return sfBare{}, sfFail("byte sequence is not base64")
		}
	}
	return sfBytesOf(b), nil
}

// Serialization (RFC 8941 section 4.1).

func serKey(k string) (string, error) {
	if k == "" || !isSFKeyStart(k[0]) {
		return "", sfFail("invalid key %q", k)
	}
	for i := 1; i < len(k); i++ {
		if !isSFKeyChar(k[i]) {
			return "", sfFail("invalid key %q", k)
		}
	}
	return k, nil
}

func (b sfBare) serialize() (string, error) {
	switch b.kind {
	case sfInteger:
		if b.n > 999999999999999 || b.n < -999999999999999 {
			return "", sfFail("integer out of range")
		}
		return strconv.FormatInt(b.n, 10), nil
	case sfString:
		var sb strings.Builder
		sb.WriteByte('"')
		for i := 0; i < len(b.s); i++ {
			c := b.s[i]
			if c < 0x20 || c >= 0x7f {
				return "", sfFail("string %q has a character that structured fields cannot carry", b.s)
			}
			if c == '"' || c == '\\' {
				sb.WriteByte('\\')
			}
			sb.WriteByte(c)
		}
		sb.WriteByte('"')
		return sb.String(), nil
	case sfToken:
		if b.s == "" || !(isSFAlpha(b.s[0]) || b.s[0] == '*') {
			return "", sfFail("invalid token %q", b.s)
		}
		for i := 1; i < len(b.s); i++ {
			if !isSFTokenChar(b.s[i]) {
				return "", sfFail("invalid token %q", b.s)
			}
		}
		return b.s, nil
	case sfBytes:
		return ":" + base64.StdEncoding.EncodeToString(b.b) + ":", nil
	case sfBool:
		if b.t {
			return "?1", nil
		}
		return "?0", nil
	}
	return "", sfFail("unknown item kind")
}

func serParams(params []sfParam) (string, error) {
	var sb strings.Builder
	for _, q := range params {
		k, err := serKey(q.key)
		if err != nil {
			return "", err
		}
		sb.WriteString(";" + k)
		if q.val.kind == sfBool && q.val.t {
			continue
		}
		v, err := q.val.serialize()
		if err != nil {
			return "", err
		}
		sb.WriteString("=" + v)
	}
	return sb.String(), nil
}

func serItem(it sfItem) (string, error) {
	v, err := it.val.serialize()
	if err != nil {
		return "", err
	}
	ps, err := serParams(it.params)
	return v + ps, err
}

func serInnerList(list []sfItem, params []sfParam) (string, error) {
	parts := make([]string, len(list))
	for i, it := range list {
		s, err := serItem(it)
		if err != nil {
			return "", err
		}
		parts[i] = s
	}
	ps, err := serParams(params)
	return "(" + strings.Join(parts, " ") + ")" + ps, err
}

func serDictionary(members []sfMember) (string, error) {
	parts := make([]string, len(members))
	for i, m := range members {
		k, err := serKey(m.key)
		if err != nil {
			return "", err
		}
		switch {
		case m.inner:
			v, err := serInnerList(m.list, m.params)
			if err != nil {
				return "", err
			}
			parts[i] = k + "=" + v
		case m.item.val.kind == sfBool && m.item.val.t:
			ps, err := serParams(m.item.params)
			if err != nil {
				return "", err
			}
			parts[i] = k + ps
		default:
			v, err := serItem(m.item)
			if err != nil {
				return "", err
			}
			parts[i] = k + "=" + v
		}
	}
	return strings.Join(parts, ", "), nil
}
