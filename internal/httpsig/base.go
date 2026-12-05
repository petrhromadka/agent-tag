package httpsig

import (
	"errors"
	"net/http"
	"strings"
)

// acceptSignature asks for the agent-tag profile in the form of RFC 9421
// section 5.1: parameters without a value (created, nonce, keyid) ask the
// signer to include them.
const acceptSignature = `agent-tag=("@method" "@target-uri" "content-digest");created;nonce;keyid;alg="ed25519";tag="agent-tag"`

// errNoDigest marks a Content-Digest dictionary without the algorithm asked for.
var errNoDigest = errors.New("no such digest")

// serializeParams serializes the covered component list with the signature
// parameters: the value of the "@signature-params" line and of a
// Signature-Input member.
func serializeParams(components []string, p Params) (string, error) {
	if err := checkComponents(components); err != nil {
		return "", err
	}
	items := make([]sfItem, len(components))
	for i, c := range components {
		items[i] = sfItem{val: sfStr(c)}
	}
	var params []sfParam
	if p.Created != 0 {
		params = append(params, sfParam{"created", sfInt(p.Created)})
	}
	if p.Expires != 0 {
		params = append(params, sfParam{"expires", sfInt(p.Expires)})
	}
	for _, s := range []struct{ key, val string }{{"nonce", p.Nonce}, {"keyid", p.KeyID}, {"alg", p.Alg}, {"tag", p.Tag}} {
		if s.val != "" {
			params = append(params, sfParam{s.key, sfStr(s.val)})
		}
	}
	return serInnerList(items, params)
}

// checkComponents rejects components this package does not support and
// duplicates.
func checkComponents(components []string) error {
	seen := make(map[string]bool, len(components))
	for _, c := range components {
		switch {
		case seen[c]:
			return sfFail("duplicate component %q", c)
		case isDerived(c):
		case c == "" || c[0] == '@':
			return sfFail("unsupported derived component %q", c)
		default:
			for i := 0; i < len(c); i++ {
				if !isSFTokenChar(c[i]) || c[i] >= 'A' && c[i] <= 'Z' || c[i] == ':' || c[i] == '/' {
					return sfFail("component %q is not a lowercase header field name", c)
				}
			}
		}
		seen[c] = true
	}
	return nil
}

func isDerived(c string) bool {
	switch c {
	case "@method", "@target-uri", "@authority", "@scheme", "@path", "@query":
		return true
	}
	return false
}

// signatureBase builds the signature base of RFC 9421 section 2.5 from the
// already serialized "@signature-params" value.
func signatureBase(m Message, components []string, params string) (string, error) {
	var sb strings.Builder
	var uri *targetURI
	for _, c := range components {
		var v string
		switch c {
		case "@method":
			v = m.Method
		case "@target-uri":
			v = m.TargetURI
		case "@authority", "@scheme", "@path", "@query":
			if uri == nil {
				u, err := splitTarget(m.TargetURI)
				if err != nil {
					return "", err
				}
				uri = u
			}
			v = map[string]string{"@authority": uri.authority, "@scheme": uri.scheme, "@path": uri.path, "@query": uri.query}[c]
		default:
			var err error
			if v, err = fieldValue(m.Header, c); err != nil {
				return "", err
			}
		}
		if strings.ContainsAny(v, "\r\n") {
			return "", sfFail("component %q has a line break", c)
		}
		id, err := sfStr(c).serialize()
		if err != nil {
			return "", err
		}
		sb.WriteString(id + ": " + v + "\n")
	}
	sb.WriteString(`"@signature-params": ` + params)
	return sb.String(), nil
}

// fieldValue returns the value of a header component: the trimmed values of
// all field lines joined with ", ".
func fieldValue(h http.Header, name string) (string, error) {
	lines := trimmed(h, name)
	if len(lines) == 0 {
		return "", sfFail("covered header field %q is missing", name)
	}
	return strings.Join(lines, ", "), nil
}

// targetURI is a target URI split into the parts the derived components use.
type targetURI struct {
	scheme, authority, path, query string
}

// splitTarget splits an absolute URI without changing its escaping.
func splitTarget(raw string) (*targetURI, error) {
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok || scheme == "" || strings.ContainsAny(scheme, "/?#") {
		return nil, sfFail("target URI %q is not absolute", raw)
	}
	rest, _, _ = strings.Cut(rest, "#")
	rest, query, _ := strings.Cut(rest, "?")
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	scheme, authority = strings.ToLower(scheme), strings.ToLower(authority)
	if authority == "" {
		return nil, sfFail("target URI %q has no host", raw)
	}
	// RFC 9421 section 2.2.3: the default port is left out.
	if host, port, ok := cutPort(authority); ok && (port == "" || port == "80" && scheme == "http" || port == "443" && scheme == "https") {
		authority = host
	}
	if path == "" {
		path = "/"
	}
	return &targetURI{scheme: scheme, authority: authority, path: path, query: "?" + query}, nil
}

// cutPort splits a trailing ":port" off a host, taking IPv6 brackets into account.
func cutPort(authority string) (host, port string, ok bool) {
	i := strings.LastIndexByte(authority, ':')
	if i < 0 || strings.HasSuffix(authority, "]") || i < strings.LastIndexByte(authority, ']') {
		return authority, "", false
	}
	return authority[:i], authority[i+1:], true
}

// parseField parses all lines of a dictionary field, combined with ", ".
func parseField(h http.Header, name string) ([]sfMember, error) {
	lines := trimmed(h, name)
	if len(lines) == 0 {
		return nil, nil
	}
	return parseSFDictionary(strings.Join(lines, ", "))
}

func findMember(members []sfMember, key string) (sfMember, bool) {
	for _, m := range members {
		if m.key == key {
			return m, true
		}
	}
	return sfMember{}, false
}

// trimmed returns a copy of the field lines of name with surrounding
// whitespace removed.
func trimmed(h http.Header, name string) []string {
	var out []string
	for _, l := range h.Values(name) {
		out = append(out, strings.TrimSpace(l))
	}
	return out
}
