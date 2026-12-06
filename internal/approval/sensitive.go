package approval

import (
	"sort"

	"github.com/petrhromadka/agent-tag/catalog"
)

// MaxSensitiveClasses bounds the class ids one call's record lists.
const MaxSensitiveClasses = 8

// SensitiveFact is a path a call touches that the sensitive path classifier
// (catalog/sensitive-paths.json) puts in a class of credentials.
type SensitiveFact struct {
	// Path is the absolute path as the call named it (the lexical form).
	Path string
	Hits []catalog.SensitiveHit
}

// classify fills Sensitive from the paths of the call: the credential classes
// of every path, tested both in its resolved and in its lexical form.
func (f *Facts) classify() {
	s := catalog.DefaultSensitive()
	for _, p := range f.Paths {
		hits := s.Match(p.Lexical, f.home)
		if p.Abs != p.Lexical {
			hits = append(hits, s.Match(p.Abs, f.home)...)
		}
		hits = catalog.Hits(hits, catalog.SensitiveCredential)
		if len(hits) == 0 {
			continue
		}
		f.Sensitive = append(f.Sensitive, SensitiveFact{Path: p.Lexical, Hits: hits})
	}
}

// anySensitive reports whether the call touches a credential file; it is
// what the sensitive matcher of a rule tests.
func (f *Facts) anySensitive() bool { return len(f.Sensitive) > 0 }

// SecretAccess returns the sorted class ids of the credential files the call
// touches, at most MaxSensitiveClasses of them, leaving out the files of the
// agent that makes the call (kind is its catalog kind): Claude Code reading
// its own login is not a secret access. nil when the call touches none.
func (f *Facts) SecretAccess(kind string) []string {
	set := map[string]bool{}
	for _, s := range f.Sensitive {
		for _, h := range s.Hits {
			if kind != "" && ownedBy(h, kind) {
				continue
			}
			set[h.Class] = true
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	if len(out) > MaxSensitiveClasses {
		out = out[:MaxSensitiveClasses]
	}
	return out
}

// ownedBy says whether the file of the hit belongs to the agent of that kind.
func ownedBy(h catalog.SensitiveHit, kind string) bool {
	for _, a := range h.Agents {
		if a == kind {
			return true
		}
	}
	return false
}
