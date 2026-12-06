package jose

import (
	"encoding/json"
	"math"
	"sort"
	"strings"
	"time"
)

// Claims are the members of a token's payload. Numbers are json.Number.
type Claims map[string]any

// String returns a string claim. A claim of another type is not a string.
func (c Claims) String(name string) (string, bool) {
	s, ok := c[name].(string)
	return s, ok
}

// Strings returns a claim that is a string or an array of strings (the form
// of aud). An array with anything else in it, or an empty one, is not
// returned.
func (c Claims) Strings(name string) ([]string, bool) {
	switch v := c[name].(type) {
	case string:
		return []string{v}, true
	case []any:
		if len(v) == 0 {
			return nil, false
		}
		out := make([]string, 0, len(v))
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// Time returns a NumericDate claim (RFC 7519: seconds since the epoch, with a
// fraction allowed). present is false when the claim is not there; ok is
// false when it is there and is not a usable number.
func (c Claims) Time(name string) (t time.Time, present, ok bool) {
	raw, present := c[name]
	if !present {
		return time.Time{}, false, true
	}
	n, isNum := raw.(json.Number)
	if !isNum {
		return time.Time{}, true, false
	}
	f, err := n.Float64()
	// Bound the date so the conversion below cannot overflow.
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 253402300799 {
		return time.Time{}, true, false
	}
	sec := math.Floor(f)
	return time.Unix(int64(sec), int64((f-sec)*1e9)).UTC(), true, true
}

// Compact renders a claim for one line of output: a string as it is, other
// JSON values as compact JSON, cut at limit runes.
func (c Claims) Compact(name string, limit int) string {
	v, ok := c[name]
	if !ok {
		return ""
	}
	var s string
	if str, isStr := v.(string); isStr {
		s = str
	} else {
		b, err := json.Marshal(v)
		if err != nil {
			return ""
		}
		s = string(b)
	}
	r := []rune(s)
	if limit > 0 && len(r) > limit {
		return string(r[:limit]) + "..."
	}
	return s
}

// Names returns the claim names, sorted.
func (c Claims) Names() []string {
	out := make([]string, 0, len(c))
	for k := range c {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// hasToken reports whether a space-separated claim (the Entra facet claims)
// holds one value.
func hasToken(spaced, want string) bool {
	for _, f := range strings.Fields(spaced) {
		if f == want {
			return true
		}
	}
	return false
}
