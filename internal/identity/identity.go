// Package identity recognizes the links of a tag that name the same agent in
// another identity system: a SPIFFE ID and a Microsoft Entra Agent ID. The
// links are signed by the tag's owner for correlation only. This package
// checks their shape, so that a typo or a wrong kind of id shows where
// people read the tag, and compares them with the claims of an identity token
// that internal/jose verified offline (Compare): a link is claimed until such
// a token says the same (verified) or something else (mismatch). Nothing
// here asks SPIRE or Entra.
package identity

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Link names agent-tag uses for the ids it recognizes. Other names in a
// tag's links stay plain correlation data.
const (
	LinkSPIFFE         = "spiffe_id"
	LinkEntraAgent     = "entra_agent_id"
	LinkEntraBlueprint = "entra_blueprint_id"
	LinkEntraTenant    = "entra_tenant_id"
)

// Kinds of identity.
const (
	KindSPIFFE = "spiffe"
	KindEntra  = "entra"
)

// Link is one recognized identity link of a tag.
type Link struct {
	Kind  string `json:"kind"`  // KindSPIFFE or KindEntra
	Name  string `json:"name"`  // the link name in the tag
	Label string `json:"label"` // what to call it in output
	Value string `json:"value"`
	// Valid is false when the value does not have the shape of its kind;
	// Problem then says why.
	Valid   bool   `json:"valid"`
	Problem string `json:"problem,omitempty"`
	// TrustDomain and Path are the parts of a valid SPIFFE ID.
	TrustDomain string `json:"trust_domain,omitempty"`
	Path        string `json:"path,omitempty"`
	// State is set where something can say whether the link was checked
	// against a token (StateClaimed, StateVerified or StateMismatch); FromLinks
	// leaves it empty.
	State string `json:"state,omitempty"`
}

// recognized lists the link names in display order.
var recognized = []struct{ name, kind, label string }{
	{LinkSPIFFE, KindSPIFFE, "SPIFFE ID"},
	{LinkEntraAgent, KindEntra, "Entra Agent ID"},
	{LinkEntraBlueprint, KindEntra, "Entra blueprint"},
	{LinkEntraTenant, KindEntra, "Entra tenant"},
}

// FromLinks returns the recognized identity links of a tag's links member in
// a fixed order: the SPIFFE ID, then the Entra ids.
func FromLinks(links map[string]string) []Link {
	var out []Link
	for _, r := range recognized {
		v, ok := links[r.name]
		if !ok {
			continue
		}
		l := Link{Kind: r.kind, Name: r.name, Label: r.label, Value: v, Valid: true}
		switch r.kind {
		case KindSPIFFE:
			td, path, err := ParseSPIFFE(v)
			if err != nil {
				l.Valid, l.Problem = false, err.Error()
			} else {
				l.TrustDomain, l.Path = td, path
			}
		case KindEntra:
			if err := CheckGUID(v); err != nil {
				l.Valid, l.Problem = false, err.Error()
			}
		}
		out = append(out, l)
	}
	return out
}

// Other returns the names of links that are not recognized identity links,
// sorted.
func Other(links map[string]string) []string {
	known := map[string]bool{}
	for _, r := range recognized {
		known[r.name] = true
	}
	var names []string
	for k := range links {
		if !known[k] {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	return names
}

// Text renders a link for one line of output: the value, then a note when
// it is not valid, then its state when it has one.
func (l Link) Text() string {
	s := l.Value
	if !l.Valid {
		s += "  (not valid: " + l.Problem + ")"
	}
	if l.State != "" {
		s += "  [" + l.State + "]"
	}
	return s
}

var (
	trustDomainRe = regexp.MustCompile(`^[a-z0-9._-]+$`)
	segmentRe     = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	guidRe        = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

const maxSPIFFE = 2048

// ParseSPIFFE checks a workload SPIFFE ID, spiffe://<trust domain>/<path>, by
// the SPIFFE-ID specification: lowercase trust domain of letters, digits,
// dots, dashes and underscores, no port, user info, query or fragment, and a
// path of non-empty segments that are neither "." nor "..". A workload id
// needs a path, so a bare trust domain is refused. It returns the trust
// domain and the path (with its leading slash).
func ParseSPIFFE(id string) (trustDomain, path string, err error) {
	rest, ok := strings.CutPrefix(id, "spiffe://")
	if !ok {
		return "", "", errors.New("must start with spiffe://")
	}
	if len(id) > maxSPIFFE {
		return "", "", fmt.Errorf("longer than %d bytes", maxSPIFFE)
	}
	if strings.ContainsAny(rest, "?#") {
		return "", "", errors.New("query and fragment are not allowed")
	}
	td, p, hasPath := strings.Cut(rest, "/")
	switch {
	case td == "":
		return "", "", errors.New("trust domain is empty")
	case strings.Contains(td, "@"):
		return "", "", errors.New("user info is not allowed")
	case strings.Contains(td, ":"):
		return "", "", errors.New("port is not allowed")
	case !trustDomainRe.MatchString(td):
		return "", "", fmt.Errorf("trust domain %q must use lowercase letters, digits, '.', '-' and '_'", td)
	case !hasPath || p == "":
		return "", "", errors.New("a workload id needs a path after the trust domain")
	}
	for _, seg := range strings.Split(p, "/") {
		switch {
		case seg == "":
			return "", "", errors.New("path has an empty segment")
		case seg == "." || seg == "..":
			return "", "", fmt.Errorf("path has a %q segment", seg)
		case !segmentRe.MatchString(seg):
			return "", "", fmt.Errorf("path segment %q must use letters, digits, '.', '-' and '_'", seg)
		}
	}
	return td, "/" + p, nil
}

// CheckGUID checks that s is a GUID in its canonical 8-4-4-4-12 form, the
// shape of every Microsoft Entra object id and tenant id.
func CheckGUID(s string) error {
	if !guidRe.MatchString(s) {
		return errors.New("want a GUID such as 00000000-0000-0000-0000-000000000000")
	}
	return nil
}
