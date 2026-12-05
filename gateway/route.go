package gateway

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// Route sends the requests below a path prefix to an upstream.
type Route struct {
	// Prefix starts and ends with "/", for example "/anthropic/".
	Prefix string
	// Upstream is the base URL: https, or http to a loopback host. The
	// request path below the prefix is appended to its path.
	Upstream *url.URL
}

// DefaultRoutes are the routes of a gateway started without any: the three
// vendor APIs the reference sidecar points agents at.
func DefaultRoutes() []Route {
	var rs []Route
	for _, spec := range []string{
		"/anthropic/=https://api.anthropic.com",
		"/openai/=https://api.openai.com",
		"/gemini/=https://generativelanguage.googleapis.com",
	} {
		r, err := ParseRoute(spec)
		if err != nil {
			panic(err) // the constants above are valid
		}
		rs = append(rs, r)
	}
	return rs
}

// ParseRoute parses "<path prefix>=<upstream URL>".
func ParseRoute(spec string) (Route, error) {
	prefix, raw, ok := strings.Cut(spec, "=")
	if !ok {
		return Route{}, fmt.Errorf("route %q: want <path prefix>=<upstream URL>", spec)
	}
	if len(prefix) < 2 || !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") {
		return Route{}, fmt.Errorf("route %q: the prefix must start and end with \"/\"", spec)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return Route{}, fmt.Errorf("route %q: invalid upstream URL", spec)
	}
	r := Route{Prefix: prefix, Upstream: u}
	return r, r.check()
}

// check enforces the upstream rules: https, or plain http to loopback only,
// with no credentials, query or fragment in the URL.
func (r Route) check() error {
	u := r.Upstream
	switch {
	case u == nil || u.Host == "":
		return fmt.Errorf("route %s: no upstream URL", r.Prefix)
	case u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "":
		return fmt.Errorf("route %s: the upstream URL must not carry credentials, a query or a fragment", r.Prefix)
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && isLoopbackHost(u.Hostname()):
		return nil
	case u.Scheme == "http":
		return fmt.Errorf("route %s: plain http is allowed only to a loopback address; use https", r.Prefix)
	}
	return fmt.Errorf("route %s: the upstream URL must be https", r.Prefix)
}

func isLoopbackHost(h string) bool {
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return strings.EqualFold(h, "localhost")
}

// sortRoutes orders routes by descending prefix length, so the first match
// is the longest.
func sortRoutes(rs []Route) []Route {
	out := append([]Route(nil), rs...)
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].Prefix) > len(out[j].Prefix) })
	return out
}

// MatchRoute returns the route with the longest prefix of the escaped
// request path, and the rest of the path: the prefix is removed but one
// leading "/" is kept.
func MatchRoute(routes []Route, escapedPath string) (Route, string, bool) {
	var best Route
	for _, r := range routes {
		if strings.HasPrefix(escapedPath, r.Prefix) && len(r.Prefix) > len(best.Prefix) {
			best = r
		}
	}
	if best.Prefix == "" {
		return Route{}, "", false
	}
	return best, "/" + escapedPath[len(best.Prefix):], true
}

// target returns the upstream URL for the rest of a path (escaped, starting
// with "/") and the raw query: the rest is appended to the upstream's path.
func (r Route) target(rest, rawQuery string) (*url.URL, error) {
	base := strings.TrimSuffix(r.Upstream.EscapedPath(), "/")
	u, err := url.Parse(r.Upstream.Scheme + "://" + r.Upstream.Host + base + rest)
	if err != nil {
		return nil, err
	}
	u.RawQuery = rawQuery
	return u, nil
}

// hasDotSegment reports whether an escaped path has a "." or ".." segment,
// which would let a request climb out of the route's upstream path.
func hasDotSegment(escapedPath string) bool {
	p, err := url.PathUnescape(escapedPath)
	if err != nil {
		return true
	}
	for _, s := range strings.Split(p, "/") {
		if s == "." || s == ".." {
			return true
		}
	}
	return false
}
