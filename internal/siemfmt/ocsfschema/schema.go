// Package ocsfschema checks an OCSF event against the schema files of the OCSF
// release agent-tag pins (internal/siemfmt/testdata/ocsf-1.10, a trimmed copy
// of github.com/ocsf/ocsf-schema at its 1.10 release commit). It exists for
// tests: the OCSF project publishes no Go validator and agent-tag may not add a
// dependency, so this reads the schema's own JSON files and checks the rules a
// receiving pipeline relies on:
//
//   - every attribute of an event, and of every object in it, is defined by the
//     class (with its profiles) or by the object; only "unmapped" is free-form;
//   - an attribute of a profile is used only when the event's metadata.profiles
//     lists the profile, and the class allows the profile;
//   - required attributes are present, "at_least_one" constraints hold;
//   - values have the dictionary type (string, integer, boolean, timestamp, a
//     regular expression where the dictionary has one, an object);
//   - enum values (the *_id attributes) are defined, and their caption sibling
//     says what the schema says, except for the "Other" value;
//   - class_uid, category_uid and type_uid agree.
//
// It does not check what the schema cannot say: that a value is true.
package ocsfschema

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Schema is a loaded copy of the OCSF schema files.
type Schema struct {
	dir     string
	version string
	dict    dictionary
	cats    map[string]category
	defs    map[string]*def // by "class:name" or "object:name"
	Loaded  map[string]bool // the files read so far, relative to the directory
}

type category struct {
	UID     int    `json:"uid"`
	Caption string `json:"caption"`
}

type dictionary struct {
	Attributes map[string]dictAttr `json:"attributes"`
	Types      struct {
		Attributes map[string]dictType `json:"attributes"`
	} `json:"types"`
}

type dictAttr struct {
	Type    string               `json:"type"`
	IsArray bool                 `json:"is_array"`
	Sibling string               `json:"sibling"`
	Enum    map[string]enumValue `json:"enum"`
}

type enumValue struct {
	Caption string `json:"caption"`
}

type dictType struct {
	Type   string `json:"type"`
	Regex  string `json:"regex"`
	MaxLen int    `json:"max_len"`
	Range  []int  `json:"range"`
}

// attr is an attribute of a class or an object, with everything merged from
// the dictionary, the parents and the profiles.
type attr struct {
	name        string
	typ         string
	isArray     bool
	sibling     string
	enum        map[string]string
	requirement string
	profile     string
}

type def struct {
	kind       string // "class" or "object"
	name       string
	caption    string
	uid        int
	category   string
	attrs      map[string]*attr
	atLeastOne []string
	profiles   map[string]bool // the profiles the class (and its parents) lists
}

// Load reads the schema files below dir.
func Load(dir string) (*Schema, error) {
	s := &Schema{dir: dir, defs: map[string]*def{}, Loaded: map[string]bool{}}
	var ver struct {
		Version string `json:"version"`
	}
	if err := s.readJSON("version.json", &ver); err != nil {
		return nil, err
	}
	s.version = ver.Version
	if err := s.readJSON("dictionary.json", &s.dict); err != nil {
		return nil, err
	}
	var cats struct {
		Attributes map[string]category `json:"attributes"`
	}
	if err := s.readJSON("categories.json", &cats); err != nil {
		return nil, err
	}
	s.cats = cats.Attributes
	return s, nil
}

// Version is the schema version of version.json ("1.10.0").
func (s *Schema) Version() string { return s.version }

func (s *Schema) readJSON(rel string, v any) error {
	data, err := os.ReadFile(filepath.Join(s.dir, filepath.FromSlash(rel)))
	if err != nil {
		return err
	}
	s.Loaded[rel] = true
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s: %w", rel, err)
	}
	return nil
}

// find returns the relative path of the definition file of name below the
// directories of kind.
func (s *Schema) find(kind, name string) (string, error) {
	roots := []string{"objects"}
	if kind == "class" {
		roots = []string{"events"}
	}
	var found string
	for _, root := range roots {
		_ = filepath.WalkDir(filepath.Join(s.dir, root), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && d.Name() == name+".json" {
				rel, _ := filepath.Rel(s.dir, p)
				found = filepath.ToSlash(rel)
			}
			return nil
		})
	}
	if found == "" {
		return "", fmt.Errorf("the %s %q is not vendored in %s", kind, name, s.dir)
	}
	return found, nil
}

type rawDef struct {
	Caption     string                     `json:"caption"`
	Extends     string                     `json:"extends"`
	Name        string                     `json:"name"`
	UID         int                        `json:"uid"`
	Category    string                     `json:"category"`
	Profiles    []string                   `json:"profiles"`
	Attributes  map[string]json.RawMessage `json:"attributes"`
	Constraints struct {
		AtLeastOne []string `json:"at_least_one"`
	} `json:"constraints"`
}

func (s *Schema) def(kind, name string) (*def, error) {
	key := kind + ":" + name
	if d, ok := s.defs[key]; ok {
		return d, nil
	}
	rel, err := s.find(kind, name)
	if err != nil {
		return nil, err
	}
	var raw rawDef
	if err := s.readJSON(rel, &raw); err != nil {
		return nil, err
	}
	d := &def{kind: kind, name: name, caption: raw.Caption, uid: raw.UID, category: raw.Category, attrs: map[string]*attr{}, profiles: map[string]bool{}}
	if raw.Extends != "" {
		p, err := s.def(kind, raw.Extends)
		if err != nil {
			return nil, err
		}
		for k, a := range p.attrs {
			c := *a
			c.enum = copyEnum(a.enum)
			d.attrs[k] = &c
		}
		for k := range p.profiles {
			d.profiles[k] = true
		}
		d.atLeastOne = p.atLeastOne
		if d.category == "" {
			d.category = p.category
		}
	}
	for _, p := range raw.Profiles {
		d.profiles[p] = true
	}
	if len(raw.Constraints.AtLeastOne) > 0 {
		d.atLeastOne = raw.Constraints.AtLeastOne
	}
	// the profiles first: the attributes of the class override what a profile says
	var includes []string
	if raw, ok := raw.Attributes["$include"]; ok {
		if err := json.Unmarshal(raw, &includes); err != nil {
			return nil, fmt.Errorf("%s: $include: %w", rel, err)
		}
	}
	for _, inc := range includes {
		var prof rawDef
		if err := s.readJSON(inc, &prof); err != nil {
			return nil, err
		}
		pname := strings.TrimSuffix(filepath.Base(inc), ".json")
		for k, v := range prof.Attributes {
			if _, exists := d.attrs[k]; exists {
				continue
			}
			members, err := members(v)
			if err != nil {
				return nil, fmt.Errorf("%s: %s: %w", inc, k, err)
			}
			a := s.newAttr(k)
			merge(a, members)
			a.profile = pname
			d.attrs[k] = a
		}
	}
	for k, v := range raw.Attributes {
		if k == "$include" {
			continue
		}
		members, err := members(v)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", rel, k, err)
		}
		a, ok := d.attrs[k]
		if !ok {
			a = s.newAttr(k)
			d.attrs[k] = a
		}
		merge(a, members)
	}
	if kind == "class" && raw.UID > 0 {
		// the class adds its own identifiers to the enums of class_uid and category_uid
		if cat, ok := s.cats[d.category]; ok {
			if a := d.attrs["class_uid"]; a != nil {
				a.enum = copyEnum(a.enum)
				if a.enum == nil {
					a.enum = map[string]string{}
				}
				a.enum[strconv.Itoa(cat.UID*1000+raw.UID)] = raw.Caption
			}
			if a := d.attrs["category_uid"]; a != nil {
				a.enum = copyEnum(a.enum)
				if a.enum == nil {
					a.enum = map[string]string{}
				}
				a.enum[strconv.Itoa(cat.UID)] = cat.Caption
			}
		}
	}
	s.defs[key] = d
	return d, nil
}

func members(raw json.RawMessage) (map[string]any, error) {
	var m map[string]any
	return m, json.Unmarshal(raw, &m)
}

func copyEnum(e map[string]string) map[string]string {
	if e == nil {
		return nil
	}
	c := make(map[string]string, len(e))
	for k, v := range e {
		c[k] = v
	}
	return c
}

// newAttr starts an attribute from its dictionary entry.
func (s *Schema) newAttr(name string) *attr {
	a := &attr{name: name}
	if d, ok := s.dict.Attributes[name]; ok {
		a.typ, a.isArray, a.sibling = d.Type, d.IsArray, d.Sibling
		if len(d.Enum) > 0 {
			a.enum = map[string]string{}
			for k, v := range d.Enum {
				a.enum[k] = v.Caption
			}
		}
	}
	return a
}

// merge applies the members of a class or object attribute over a.
func merge(a *attr, m map[string]any) {
	if r, ok := m["requirement"].(string); ok {
		a.requirement = r
	}
	if p, ok := m["profile"]; ok {
		if ps, isStr := p.(string); isStr {
			a.profile = ps
		} else {
			a.profile = ""
		}
	}
	if e, ok := m["enum"].(map[string]any); ok {
		if a.enum == nil {
			a.enum = map[string]string{}
		}
		for k, v := range e {
			if vm, ok := v.(map[string]any); ok {
				if c, ok := vm["caption"].(string); ok {
					a.enum[k] = c
				}
			}
		}
	}
}

// Validate checks one event, the JSON text of a single OCSF event, and returns
// everything that is wrong with it.
func (s *Schema) Validate(event []byte) []string {
	dec := json.NewDecoder(strings.NewReader(string(event)))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return []string{"not a JSON object: " + err.Error()}
	}
	uidNum, ok := m["class_uid"].(json.Number)
	if !ok {
		return []string{"class_uid is missing or not a number"}
	}
	uid, err := strconv.Atoi(uidNum.String())
	if err != nil {
		return []string{"class_uid is not an integer"}
	}
	name, ok := classByUID(uid)
	if !ok {
		return []string{fmt.Sprintf("class_uid %d is not one of the vendored classes", uid)}
	}
	d, err := s.def("class", name)
	if err != nil {
		return []string{err.Error()}
	}
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }

	cat, ok := s.cats[d.category]
	switch {
	case !ok:
		add("the category %q of %s is not in categories.json", d.category, name)
	case d.category != "":
		if n, _ := m["category_uid"].(json.Number); n.String() != strconv.Itoa(cat.UID) {
			add("category_uid is %v, the category %s is %d", m["category_uid"], d.category, cat.UID)
		}
		if cn, has := m["category_name"].(string); has && cn != cat.Caption {
			add("category_name %q is not %q", cn, cat.Caption)
		}
	}
	if cn, has := m["class_name"].(string); has && cn != d.caption {
		add("class_name %q is not %q", cn, d.caption)
	}
	if want := d.category; want != "" {
		if cat.UID*1000+d.uid != uid {
			add("class_uid %d is not category %d * 1000 + class %d", uid, cat.UID, d.uid)
		}
	}
	if aid, ok := m["activity_id"].(json.Number); ok {
		if tid, ok := m["type_uid"].(json.Number); !ok || tid.String() != strconv.Itoa(uid*100+atoi(aid.String())) {
			add("type_uid %v is not class_uid * 100 + activity_id (%d)", m["type_uid"], uid*100+atoi(aid.String()))
		}
	}
	profiles := map[string]bool{}
	if md, ok := m["metadata"].(map[string]any); ok {
		if v, _ := md["version"].(string); v != s.version {
			add("metadata.version %q is not the pinned schema version %q", v, s.version)
		}
		if ps, ok := md["profiles"].([]any); ok {
			for _, p := range ps {
				name, _ := p.(string)
				profiles[name] = true
				if !d.profiles[name] {
					add("metadata.profiles lists %q, which the class %s does not allow", name, d.name)
				}
			}
		}
	}
	errs = append(errs, s.check("", m, d, profiles)...)
	sort.Strings(errs)
	return errs
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// classByUID names the vendored classes.
func classByUID(uid int) (string, bool) {
	switch uid {
	case 1001:
		return "file_activity", true
	case 1007:
		return "process_activity", true
	case 2004:
		return "detection_finding", true
	case 6003:
		return "api_activity", true
	}
	return "", false
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

// check validates the members of m against d.
func (s *Schema) check(path string, m map[string]any, d *def, profiles map[string]bool) []string {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	for k, v := range m {
		a, ok := d.attrs[k]
		if !ok {
			add("%s: %s has no attribute %q", join(path, k), d.name, k)
			continue
		}
		if a.profile != "" && !profiles[a.profile] {
			add("%s: the attribute belongs to the profile %q, which metadata.profiles does not list", join(path, k), a.profile)
		}
		if v == nil {
			add("%s: null (leave an unset attribute out)", join(path, k))
			continue
		}
		errs = append(errs, s.value(join(path, k), v, a, profiles)...)
		if a.sibling != "" && len(a.enum) > 0 {
			key := scalarKey(v)
			if sv, ok := m[a.sibling].(string); ok && key != "99" {
				if want, known := a.enum[key]; known && want != sv {
					add("%s: %q is not the caption %q of %s %s", join(path, a.sibling), sv, want, k, key)
				}
			}
		}
	}
	for k, a := range d.attrs {
		if a.requirement == "required" && (a.profile == "" || profiles[a.profile]) {
			if _, ok := m[k]; !ok {
				add("%s: the required attribute %q of %s is missing", path, k, d.name)
			}
		}
	}
	if len(d.atLeastOne) > 0 {
		has := false
		for _, k := range d.atLeastOne {
			if _, ok := m[k]; ok {
				has = true
			}
		}
		if !has {
			add("%s: %s needs at least one of %s", path, d.name, strings.Join(d.atLeastOne, ", "))
		}
	}
	return errs
}

func scalarKey(v any) string {
	switch x := v.(type) {
	case json.Number:
		return x.String()
	case string:
		return x
	}
	return ""
}

// value validates one attribute value (an array of them for an array attribute).
func (s *Schema) value(path string, v any, a *attr, profiles map[string]bool) []string {
	if a.isArray {
		list, ok := v.([]any)
		if !ok {
			return []string{path + ": want an array"}
		}
		var errs []string
		for i, el := range list {
			errs = append(errs, s.scalar(fmt.Sprintf("%s[%d]", path, i), el, a, profiles)...)
		}
		return errs
	}
	return s.scalar(path, v, a, profiles)
}

var regexCache = map[string]*regexp.Regexp{}

func (s *Schema) scalar(path string, v any, a *attr, profiles map[string]bool) []string {
	if a.typ == "" {
		return []string{path + ": the attribute is not in the dictionary"}
	}
	if a.typ == "object" || a.typ == "json_t" {
		if a.typ == "object" {
			if _, ok := v.(map[string]any); !ok {
				return []string{path + ": want an object"}
			}
		}
		return nil
	}
	if t, ok := s.dict.Types.Attributes[a.typ]; ok {
		return s.primitive(path, v, a, t)
	}
	if prim := s.primitiveName(a.typ); prim != "" {
		return s.primitive(path, v, a, dictType{Type: prim})
	}
	// an object type
	m, ok := v.(map[string]any)
	if !ok {
		return []string{path + ": want an object of type " + a.typ}
	}
	od, err := s.def("object", a.typ)
	if err != nil {
		return []string{path + ": " + err.Error()}
	}
	return s.check(path, m, od, profiles)
}

func (s *Schema) primitiveName(t string) string {
	switch t {
	case "string_t", "integer_t", "long_t", "float_t", "boolean_t":
		return t
	}
	return ""
}

// primitive checks a scalar against a dictionary type, following its parents.
func (s *Schema) primitive(path string, v any, a *attr, t dictType) []string {
	var errs []string
	add := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	base := a.typ
	var regexes []string
	maxLen := 0
	var rng []int
	for cur, depth := a.typ, 0; depth < 8; depth++ {
		dt, ok := s.dict.Types.Attributes[cur]
		if !ok {
			base = cur
			break
		}
		if dt.Regex != "" {
			regexes = append(regexes, dt.Regex)
		}
		if dt.MaxLen > 0 && maxLen == 0 {
			maxLen = dt.MaxLen
		}
		if len(dt.Range) == 2 && rng == nil {
			rng = dt.Range
		}
		if dt.Type == "" {
			base = cur
			break
		}
		cur = dt.Type
	}
	switch base {
	case "string_t":
		str, ok := v.(string)
		if !ok {
			add("%s: want a string, got %T", path, v)
			break
		}
		if maxLen > 0 && len(str) > maxLen {
			add("%s: longer than %d", path, maxLen)
		}
		for _, rx := range regexes {
			re, ok := regexCache[rx]
			if !ok {
				re = regexp.MustCompile(rx)
				regexCache[rx] = re
			}
			if !re.MatchString(str) {
				add("%s: %q does not match the dictionary's pattern for %s", path, str, a.typ)
			}
		}
	case "integer_t", "long_t":
		n, ok := v.(json.Number)
		if !ok {
			add("%s: want an integer, got %T", path, v)
			break
		}
		i, err := strconv.ParseInt(n.String(), 10, 64)
		if err != nil {
			add("%s: %s is not an integer", path, n)
			break
		}
		if rng != nil && (i < int64(rng[0]) || i > int64(rng[1])) {
			add("%s: %d is outside %v", path, i, rng)
		}
	case "float_t":
		if _, ok := v.(json.Number); !ok {
			add("%s: want a number, got %T", path, v)
		}
	case "boolean_t":
		if _, ok := v.(bool); !ok {
			add("%s: want a boolean, got %T", path, v)
		}
	default:
		add("%s: type %s is not understood", path, a.typ)
	}
	if len(a.enum) > 0 && len(errs) == 0 {
		if _, ok := a.enum[scalarKey(v)]; !ok {
			add("%s: %v is not a value of the enum", path, v)
		}
	}
	return errs
}
