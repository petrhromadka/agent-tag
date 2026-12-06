package inventory

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// ParseTOML decodes TOML as parseTOML does, for other packages that read a
// vendor's TOML configuration (managed settings).
func ParseTOML(data []byte) (any, error) { return parseTOML(data) }

// parseTOML decodes the TOML an agent's configuration uses (tables, arrays
// of tables, dotted keys, strings of all four kinds, numbers, booleans, dates
// kept as text, arrays and inline tables) into generic values: tables are
// map[string]any, arrays []any. It is not a validating parser: it accepts
// what it can read and reports the first line it cannot.
func parseTOML(data []byte) (any, error) {
	p := &tomlParser{s: strings.TrimPrefix(string(data), "\xef\xbb\xbf")}
	root := map[string]any{}
	cur := root
	for {
		p.skipBlank()
		if p.eof() {
			return root, nil
		}
		if p.peek() == '[' {
			array := strings.HasPrefix(p.s[p.i:], "[[")
			if array {
				p.i += 2
			} else {
				p.i++
			}
			path, err := p.keyPath(']')
			if err != nil {
				return nil, err
			}
			if !p.eat(']') || (array && !p.eat(']')) {
				return nil, p.errf("unterminated table header")
			}
			if cur, err = tomlTable(root, path, array); err != nil {
				return nil, p.errf("%v", err)
			}
			p.skipLineEnd()
			continue
		}
		path, err := p.keyPath('=')
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if !p.eat('=') {
			return nil, p.errf("expected = after key")
		}
		p.skipSpace()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		dst := cur
		for _, k := range path[:len(path)-1] {
			next, ok := dst[k].(map[string]any)
			if !ok {
				if _, exists := dst[k]; exists {
					return nil, p.errf("key %q is not a table", k)
				}
				next = map[string]any{}
				dst[k] = next
			}
			dst = next
		}
		dst[path[len(path)-1]] = v
		p.skipLineEnd()
	}
}

// tomlTable returns the table at path below root, creating it. For an array
// of tables it appends a new table to the array at path.
func tomlTable(root map[string]any, path []string, array bool) (map[string]any, error) {
	cur := root
	for i, k := range path {
		last := i == len(path)-1
		switch v := cur[k].(type) {
		case nil:
			if last && array {
				t := map[string]any{}
				cur[k] = []any{t}
				return t, nil
			}
			t := map[string]any{}
			cur[k] = t
			cur = t
		case map[string]any:
			if last && array {
				return nil, fmt.Errorf("%q is a table, not an array of tables", k)
			}
			cur = v
		case []any:
			if len(v) == 0 {
				return nil, fmt.Errorf("%q is an empty array", k)
			}
			if last && array {
				t := map[string]any{}
				cur[k] = append(v, t)
				return t, nil
			}
			t, ok := v[len(v)-1].(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%q is an array of values", k)
			}
			cur = t
		default:
			return nil, fmt.Errorf("%q is not a table", k)
		}
	}
	return cur, nil
}

// maxTOMLDepth bounds the nesting of arrays and inline tables, so that a
// hostile file cannot exhaust the stack.
const maxTOMLDepth = 64

type tomlParser struct {
	s     string
	i     int
	depth int
}

func (p *tomlParser) eof() bool  { return p.i >= len(p.s) }
func (p *tomlParser) peek() byte { return p.s[p.i] }

func (p *tomlParser) eat(c byte) bool {
	if !p.eof() && p.s[p.i] == c {
		p.i++
		return true
	}
	return false
}

func (p *tomlParser) errf(format string, args ...any) error {
	line := 1 + strings.Count(p.s[:min(p.i, len(p.s))], "\n")
	return fmt.Errorf("toml line %d: %s", line, fmt.Sprintf(format, args...))
}

// skipSpace skips blanks and tabs on the line.
func (p *tomlParser) skipSpace() {
	for !p.eof() && (p.s[p.i] == ' ' || p.s[p.i] == '\t') {
		p.i++
	}
}

// skipBlank skips white space, line breaks and comments.
func (p *tomlParser) skipBlank() {
	for !p.eof() {
		switch p.s[p.i] {
		case ' ', '\t', '\r', '\n':
			p.i++
		case '#':
			for !p.eof() && p.s[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

// skipLineEnd skips what may follow a value: blanks, a comment, the line
// break.
func (p *tomlParser) skipLineEnd() {
	p.skipSpace()
	if !p.eof() && p.s[p.i] == '#' {
		for !p.eof() && p.s[p.i] != '\n' {
			p.i++
		}
	}
}

// keyPath reads a dotted key up to the byte stop.
func (p *tomlParser) keyPath(stop byte) ([]string, error) {
	var path []string
	for {
		p.skipSpace()
		if p.eof() {
			return nil, p.errf("unexpected end of file in a key")
		}
		var k string
		switch p.peek() {
		case '"':
			s, err := p.basicString()
			if err != nil {
				return nil, err
			}
			k = s
		case '\'':
			s, err := p.literalString()
			if err != nil {
				return nil, err
			}
			k = s
		default:
			j := p.i
			for j < len(p.s) && (p.s[j] == '-' || p.s[j] == '_' || (p.s[j] >= '0' && p.s[j] <= '9') || (p.s[j] >= 'a' && p.s[j] <= 'z') || (p.s[j] >= 'A' && p.s[j] <= 'Z')) {
				j++
			}
			if j == p.i {
				return nil, p.errf("expected a key")
			}
			k = p.s[p.i:j]
			p.i = j
		}
		path = append(path, k)
		p.skipSpace()
		if p.eat('.') {
			continue
		}
		if !p.eof() && p.peek() == stop {
			return path, nil
		}
		return nil, p.errf("expected . or %c after a key", stop)
	}
}

func (p *tomlParser) value() (any, error) {
	if p.eof() {
		return nil, p.errf("expected a value")
	}
	switch p.peek() {
	case '"':
		if strings.HasPrefix(p.s[p.i:], `"""`) {
			return p.multiline('"')
		}
		return p.basicString()
	case '\'':
		if strings.HasPrefix(p.s[p.i:], `'''`) {
			return p.multiline('\'')
		}
		return p.literalString()
	case '[':
		return p.array()
	case '{':
		return p.inlineTable()
	}
	// A bare value: boolean, number or date, up to a delimiter.
	j := p.i
	for j < len(p.s) && !strings.ContainsRune(",]}#\n\r", rune(p.s[j])) {
		j++
	}
	raw := strings.TrimSpace(p.s[p.i:j])
	p.i = j
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "":
		return nil, p.errf("expected a value")
	}
	clean := strings.ReplaceAll(raw, "_", "")
	if n, err := strconv.ParseInt(clean, 0, 64); err == nil {
		return float64(n), nil
	}
	if f, err := strconv.ParseFloat(clean, 64); err == nil {
		return f, nil
	}
	return raw, nil // a date or time, kept as text
}

func (p *tomlParser) basicString() (string, error) {
	p.i++ // opening quote
	var b strings.Builder
	for !p.eof() {
		c := p.s[p.i]
		switch c {
		case '"':
			p.i++
			return b.String(), nil
		case '\n':
			return "", p.errf("unterminated string")
		case '\\':
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			b.WriteString(r)
		default:
			b.WriteByte(c)
			p.i++
		}
	}
	return "", p.errf("unterminated string")
}

// escape reads a backslash escape at p.i.
func (p *tomlParser) escape() (string, error) {
	p.i++ // the backslash
	if p.eof() {
		return "", p.errf("unterminated escape")
	}
	c := p.s[p.i]
	p.i++
	switch c {
	case 'b':
		return "\b", nil
	case 't':
		return "\t", nil
	case 'n':
		return "\n", nil
	case 'f':
		return "\f", nil
	case 'r':
		return "\r", nil
	case 'e':
		return "\x1b", nil
	case '"':
		return `"`, nil
	case '\\':
		return `\`, nil
	case 'u', 'U':
		n := 4
		if c == 'U' {
			n = 8
		}
		if p.i+n > len(p.s) {
			return "", p.errf("short unicode escape")
		}
		code, err := strconv.ParseUint(p.s[p.i:p.i+n], 16, 32)
		if err != nil || code > unicode.MaxRune || (code >= 0xD800 && code <= 0xDFFF) {
			return "", p.errf("bad unicode escape")
		}
		p.i += n
		return string(rune(code)), nil
	}
	return "", p.errf("unknown escape \\%c", c)
}

func (p *tomlParser) literalString() (string, error) {
	p.i++
	j := strings.IndexAny(p.s[p.i:], "'\n")
	if j < 0 || p.s[p.i+j] != '\'' {
		return "", p.errf("unterminated string")
	}
	s := p.s[p.i : p.i+j]
	p.i += j + 1
	return s, nil
}

// multiline reads a """ or ”' string.
func (p *tomlParser) multiline(q byte) (string, error) {
	delim := strings.Repeat(string(q), 3)
	p.i += 3
	if strings.HasPrefix(p.s[p.i:], "\r\n") {
		p.i += 2
	} else if strings.HasPrefix(p.s[p.i:], "\n") {
		p.i++
	}
	var b strings.Builder
	for !p.eof() {
		if strings.HasPrefix(p.s[p.i:], delim) {
			p.i += 3
			// Up to two more quotes belong to the string.
			for k := 0; k < 2 && !p.eof() && p.peek() == q; k++ {
				b.WriteByte(q)
				p.i++
			}
			return b.String(), nil
		}
		if q == '"' && p.s[p.i] == '\\' {
			if j := p.i + 1; j < len(p.s) && strings.ContainsRune(" \t\r\n", rune(p.s[j])) {
				// A line-ending backslash trims the white space after it.
				p.i++
				for !p.eof() && strings.ContainsRune(" \t\r\n", rune(p.peek())) {
					p.i++
				}
				continue
			}
			r, err := p.escape()
			if err != nil {
				return "", err
			}
			b.WriteString(r)
			continue
		}
		b.WriteByte(p.s[p.i])
		p.i++
	}
	return "", p.errf("unterminated multi-line string")
}

func (p *tomlParser) array() (any, error) {
	if p.depth++; p.depth > maxTOMLDepth {
		return nil, p.errf("nested deeper than %d levels", maxTOMLDepth)
	}
	defer func() { p.depth-- }()
	p.i++ // [
	out := []any{}
	for {
		p.skipBlank()
		if p.eof() {
			return nil, p.errf("unterminated array")
		}
		if p.eat(']') {
			return out, nil
		}
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		out = append(out, v)
		p.skipBlank()
		if !p.eat(',') {
			p.skipBlank()
			if p.eat(']') {
				return out, nil
			}
			return nil, p.errf("expected , or ] in an array")
		}
	}
}

func (p *tomlParser) inlineTable() (any, error) {
	if p.depth++; p.depth > maxTOMLDepth {
		return nil, p.errf("nested deeper than %d levels", maxTOMLDepth)
	}
	defer func() { p.depth-- }()
	p.i++ // {
	out := map[string]any{}
	for {
		p.skipBlank()
		if p.eof() {
			return nil, p.errf("unterminated inline table")
		}
		if p.eat('}') {
			return out, nil
		}
		path, err := p.keyPath('=')
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if !p.eat('=') {
			return nil, p.errf("expected = in an inline table")
		}
		p.skipSpace()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		dst := out
		for _, k := range path[:len(path)-1] {
			next, ok := dst[k].(map[string]any)
			if !ok {
				next = map[string]any{}
				dst[k] = next
			}
			dst = next
		}
		dst[path[len(path)-1]] = v
		p.skipBlank()
		if !p.eat(',') {
			p.skipBlank()
			if p.eat('}') {
				return out, nil
			}
			return nil, p.errf("expected , or } in an inline table")
		}
	}
}
