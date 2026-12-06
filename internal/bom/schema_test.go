package bom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// A small JSON Schema (draft-07) validator for the test that holds the
// documents agent-tag writes to the CycloneDX 1.6 schema. The repository takes
// no module for it (go.mod holds the standard library and golang.org/x/sys
// only), so this implements the keywords the CycloneDX schemas use, and a test
// fails when a schema uses one it does not know, instead of passing silently.

// schemaFiles are the pinned schemas (testdata/schema/README.md says where they
// come from); bom-1.6.schema.json refers to the other two.
var schemaFiles = []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"}

type schemaSet struct {
	docs map[string]any
}

func loadSchemas(t testing.TB) *schemaSet {
	t.Helper()
	s := &schemaSet{docs: map[string]any{}}
	for _, name := range schemaFiles {
		data, err := os.ReadFile(filepath.Join("testdata", "schema", name))
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var v any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		s.docs[name] = v
	}
	return s
}

// annotations and structure keywords that validate nothing.
var ignoredKeywords = map[string]bool{
	"$schema": true, "$id": true, "$comment": true, "title": true, "description": true, "examples": true,
	"default": true, "deprecated": true, "meta:enum": true, "definitions": true, "readOnly": true,
}

// validated keywords.
var supportedKeywords = map[string]bool{
	"type": true, "enum": true, "const": true, "properties": true, "required": true, "additionalProperties": true,
	"items": true, "additionalItems": true, "minItems": true, "maxItems": true, "uniqueItems": true,
	"minLength": true, "maxLength": true, "pattern": true, "minimum": true, "maximum": true, "format": true,
	"oneOf": true, "anyOf": true, "allOf": true, "if": true, "then": true, "else": true, "$ref": true,
}

// Validate returns the ways doc breaks the schema of the named file, or nil.
func (s *schemaSet) Validate(t testing.TB, name string, doc []byte) []string {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(doc))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return []string{"not JSON: " + err.Error()}
	}
	root, ok := s.docs[name]
	if !ok {
		t.Fatalf("no schema %s", name)
	}
	var errs []string
	s.check(t, root, name, v, "$", &errs)
	return errs
}

func (s *schemaSet) resolve(t testing.TB, ref, base string) (any, string) {
	t.Helper()
	file, frag, _ := strings.Cut(ref, "#")
	if file == "" {
		file = base
	}
	node, ok := s.docs[file]
	if !ok {
		t.Fatalf("$ref %q: no such schema file %q", ref, file)
	}
	if frag == "" {
		return node, file
	}
	for _, part := range strings.Split(strings.TrimPrefix(frag, "/"), "/") {
		m, ok := node.(map[string]any)
		if !ok {
			t.Fatalf("$ref %q: %q is not an object", ref, part)
		}
		if node, ok = m[part]; !ok {
			t.Fatalf("$ref %q: no member %q", ref, part)
		}
	}
	return node, file
}

func jsonType(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		if _, err := x.Int64(); err == nil {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return fmt.Sprintf("%T", v)
}

func typeMatches(want, got string) bool {
	return want == got || (want == "number" && got == "integer")
}

var patternCache = map[string]*regexp.Regexp{}

func (s *schemaSet) check(t testing.TB, schema any, base string, v any, path string, errs *[]string) {
	t.Helper()
	switch sc := schema.(type) {
	case bool:
		if !sc {
			*errs = append(*errs, path+": nothing is allowed here")
		}
		return
	case map[string]any:
		s.checkObject(t, sc, base, v, path, errs)
	default:
		t.Fatalf("%s: schema is a %T", path, schema)
	}
}

func (s *schemaSet) sub(t testing.TB, schema any, base string, v any, path string) []string {
	t.Helper()
	var errs []string
	s.check(t, schema, base, v, path, &errs)
	return errs
}

func (s *schemaSet) checkObject(t testing.TB, sc map[string]any, base string, v any, path string, errs *[]string) {
	t.Helper()
	bad := func(format string, args ...any) { *errs = append(*errs, path+": "+fmt.Sprintf(format, args...)) }
	for k := range sc {
		if !ignoredKeywords[k] && !supportedKeywords[k] {
			t.Fatalf("the test validator does not know the schema keyword %q (at %s); implement it before the pinned schema is updated", k, path)
		}
	}
	if ref, ok := sc["$ref"].(string); ok {
		target, file := s.resolve(t, ref, base)
		s.check(t, target, file, v, path, errs)
		return // draft-07: siblings of $ref are ignored
	}
	got := jsonType(v)
	if want, ok := sc["type"]; ok {
		var types []string
		switch w := want.(type) {
		case string:
			types = []string{w}
		case []any:
			for _, x := range w {
				types = append(types, x.(string))
			}
		}
		match := false
		for _, w := range types {
			match = match || typeMatches(w, got)
		}
		if !match {
			bad("is %s, want %s", got, strings.Join(types, " or "))
			return
		}
	}
	if enum, ok := sc["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(v) && jsonType(e) == got {
				found = true
			}
		}
		if !found {
			bad("%v is not one of the allowed values", v)
		}
	}
	if c, ok := sc["const"]; ok && fmt.Sprint(c) != fmt.Sprint(v) {
		bad("must be %v", c)
	}
	switch x := v.(type) {
	case string:
		s.checkString(t, sc, x, bad)
	case json.Number:
		f, _ := x.Float64()
		if m, ok := sc["minimum"].(json.Number); ok {
			if lo, _ := m.Float64(); f < lo {
				bad("%v is below %v", x, m)
			}
		}
		if m, ok := sc["maximum"].(json.Number); ok {
			if hi, _ := m.Float64(); f > hi {
				bad("%v is above %v", x, m)
			}
		}
		if math.IsNaN(f) {
			bad("not a number")
		}
	case []any:
		s.checkArray(t, sc, base, x, path, errs, bad)
	case map[string]any:
		s.checkMap(t, sc, base, x, path, errs, bad)
	}
	for _, k := range []string{"allOf", "anyOf", "oneOf"} {
		list, ok := sc[k].([]any)
		if !ok {
			continue
		}
		matches := 0
		var all [][]string
		for i, sub := range list {
			e := s.sub(t, sub, base, v, fmt.Sprintf("%s/%s[%d]", path, k, i))
			if len(e) == 0 {
				matches++
			}
			all = append(all, e)
		}
		switch {
		case k == "allOf" && matches != len(list):
			for _, e := range all {
				*errs = append(*errs, e...)
			}
		case k == "anyOf" && matches == 0:
			bad("matches none of the alternatives: %s", firstLines(all))
		case k == "oneOf" && matches != 1:
			bad("matches %d of the alternatives, want exactly one: %s", matches, firstLines(all))
		}
	}
	if cond, ok := sc["if"]; ok {
		if len(s.sub(t, cond, base, v, path)) == 0 {
			if then, ok := sc["then"]; ok {
				s.check(t, then, base, v, path, errs)
			}
		} else if els, ok := sc["else"]; ok {
			s.check(t, els, base, v, path, errs)
		}
	}
}

func firstLines(all [][]string) string {
	var out []string
	for _, e := range all {
		if len(e) > 0 {
			out = append(out, e[0])
		}
	}
	return strings.Join(out, " | ")
}

func (s *schemaSet) checkString(t testing.TB, sc map[string]any, x string, bad func(string, ...any)) {
	t.Helper()
	n := utf8.RuneCountInString(x)
	if m, ok := sc["minLength"].(json.Number); ok {
		if lo, _ := m.Int64(); int64(n) < lo {
			bad("is shorter than %s", m)
		}
	}
	if m, ok := sc["maxLength"].(json.Number); ok {
		if hi, _ := m.Int64(); int64(n) > hi {
			bad("is longer than %s", m)
		}
	}
	if p, ok := sc["pattern"].(string); ok {
		re := patternCache[p]
		if re == nil {
			var err error
			if re, err = regexp.Compile(p); err != nil {
				t.Fatalf("pattern %q: %v", p, err)
			}
			patternCache[p] = re
		}
		if !re.MatchString(x) {
			bad("%q does not match %s", x, p)
		}
	}
	if f, ok := sc["format"].(string); ok {
		switch f {
		case "date-time":
			if _, err := time.Parse(time.RFC3339, x); err != nil {
				bad("%q is not an RFC 3339 date-time", x)
			}
		case "uri", "iri-reference":
			// A URI reference holds no space, control character, '<', '>' or '"'.
			if x == "" || strings.ContainsAny(x, " \t\r\n<>\"\\^`{|}") {
				bad("%q is not a URI reference", x)
			} else if _, err := url.Parse(x); err != nil {
				bad("%q is not a URI reference: %v", x, err)
			}
		case "idn-email":
			if !strings.Contains(x, "@") {
				bad("%q is not an e-mail address", x)
			}
		default:
			t.Fatalf("the test validator does not know the format %q", f)
		}
	}
}

func (s *schemaSet) checkArray(t testing.TB, sc map[string]any, base string, x []any, path string, errs *[]string, bad func(string, ...any)) {
	t.Helper()
	if m, ok := sc["minItems"].(json.Number); ok {
		if lo, _ := m.Int64(); int64(len(x)) < lo {
			bad("has fewer than %s items", m)
		}
	}
	if m, ok := sc["maxItems"].(json.Number); ok {
		if hi, _ := m.Int64(); int64(len(x)) > hi {
			bad("has more than %s items", m)
		}
	}
	if u, ok := sc["uniqueItems"].(bool); ok && u {
		seen := map[string]bool{}
		for _, e := range x {
			b, _ := json.Marshal(e)
			if seen[string(b)] {
				bad("has the item %s twice", b)
			}
			seen[string(b)] = true
		}
	}
	switch items := sc["items"].(type) {
	case nil:
	case []any:
		for i, e := range x {
			switch {
			case i < len(items):
				s.check(t, items[i], base, e, fmt.Sprintf("%s[%d]", path, i), errs)
			case sc["additionalItems"] != nil:
				s.check(t, sc["additionalItems"], base, e, fmt.Sprintf("%s[%d]", path, i), errs)
			}
		}
	default:
		for i, e := range x {
			s.check(t, items, base, e, fmt.Sprintf("%s[%d]", path, i), errs)
		}
	}
}

func (s *schemaSet) checkMap(t testing.TB, sc map[string]any, base string, x map[string]any, path string, errs *[]string, bad func(string, ...any)) {
	t.Helper()
	if req, ok := sc["required"].([]any); ok {
		for _, r := range req {
			if _, ok := x[r.(string)]; !ok {
				bad("has no member %q", r)
			}
		}
	}
	props, _ := sc["properties"].(map[string]any)
	keys := make([]string, 0, len(x))
	for k := range x {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if p, ok := props[k]; ok {
			s.check(t, p, base, x[k], path+"."+k, errs)
			continue
		}
		switch add := sc["additionalProperties"].(type) {
		case nil:
		case bool:
			if !add {
				bad("has the member %q, which the schema does not allow", k)
			}
		default:
			s.check(t, add, base, x[k], path+"."+k, errs)
		}
	}
}

// The validator must reject what the schema rejects, or a green schema test
// proves nothing.
func TestSchemaValidatorRejects(t *testing.T) {
	s := loadSchemas(t)
	good := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[{"type":"application","name":"x","hashes":[{"alg":"SHA-256","content":"` + strings.Repeat("a", 64) + `"}]}]}`
	if errs := s.Validate(t, "bom-1.6.schema.json", []byte(good)); len(errs) > 0 {
		t.Fatalf("a valid BOM is refused: %v", errs)
	}
	for name, doc := range map[string]string{
		"no format":         `{"specVersion":"1.6"}`,
		"unknown member":    `{"bomFormat":"CycloneDX","specVersion":"1.6","bogus":1}`,
		"unknown type":      `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"skill","name":"x"}]}`,
		"no name":           `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"file"}]}`,
		"short hash":        `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"file","name":"x","hashes":[{"alg":"SHA-256","content":"abc"}]}]}`,
		"unknown hash alg":  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"file","name":"x","hashes":[{"alg":"CRC32","content":"` + strings.Repeat("a", 64) + `"}]}]}`,
		"bad serial":        `{"bomFormat":"CycloneDX","specVersion":"1.6","serialNumber":"123"}`,
		"bad timestamp":     `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"timestamp":"yesterday"}}`,
		"property no name":  `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"file","name":"x","properties":[{"value":"v"}]}]}`,
		"components object": `{"bomFormat":"CycloneDX","specVersion":"1.6","components":{}}`,
	} {
		if errs := s.Validate(t, "bom-1.6.schema.json", []byte(doc)); len(errs) == 0 {
			t.Errorf("%s: the validator accepts %s", name, doc)
		}
	}
}
