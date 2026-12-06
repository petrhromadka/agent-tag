package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// parseJSONC decodes JSON with comments and trailing commas (the form VS Code
// and Zed settings use) into generic values.
func parseJSONC(data []byte) (any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	var v any
	if err := json.Unmarshal(stripJSONC(data), &v); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	return v, nil
}

// parseJSON decodes strict JSON, with a BOM tolerated.
func parseJSON(data []byte) (any, error) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("not valid JSON: %w", err)
	}
	return v, nil
}

// stripJSONC removes // and /* */ comments and the commas before a closing
// bracket, leaving strings alone.
func stripJSONC(in []byte) []byte {
	out := make([]byte, 0, len(in))
	for i := 0; i < len(in); {
		c := in[i]
		switch {
		case c == '"':
			j := i + 1
			for j < len(in) && in[j] != '"' {
				if in[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(in) {
				j = len(in) - 1
			}
			out = append(out, in[i:j+1]...)
			i = j + 1
		case c == '/' && i+1 < len(in) && in[i+1] == '/':
			for i < len(in) && in[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(in) && in[i+1] == '*':
			end := bytes.Index(in[i+2:], []byte("*/"))
			if end < 0 {
				i = len(in)
			} else {
				i += end + 4
			}
			out = append(out, ' ')
		default:
			out = append(out, c)
			i++
		}
	}
	// A comma followed (past white space) by } or ] is a trailing comma.
	res := make([]byte, 0, len(out))
	for i := 0; i < len(out); i++ {
		if out[i] == '"' {
			j := i + 1
			for j < len(out) && out[j] != '"' {
				if out[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(out) {
				j = len(out) - 1
			}
			res = append(res, out[i:j+1]...)
			i = j
			continue
		}
		if out[i] == ',' {
			j := i + 1
			for j < len(out) && (out[j] == ' ' || out[j] == '\t' || out[j] == '\n' || out[j] == '\r') {
				j++
			}
			if j < len(out) && (out[j] == '}' || out[j] == ']') {
				continue
			}
		}
		res = append(res, out[i])
	}
	return res
}

// lookup returns the value at a dotted key path in a decoded document, "" for
// the document itself. A path element is looked up as one member name.
func lookup(doc any, path []string) (any, bool) {
	cur := doc
	for _, p := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[p]; !ok {
			return nil, false
		}
	}
	return cur, true
}

var errNotObject = errors.New("is not an object")
