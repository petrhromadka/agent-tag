package catalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
)

//go:embed sensitive-paths.json
var embeddedSensitive []byte

// SensitiveVersion is the version of the sensitive path catalog format.
const SensitiveVersion = 1

// Categories of a sensitive path class.
const (
	// SensitiveCredential: the file holds a secret (a key, a token, a
	// password, saved browser logins). Reading it is a secret-access.
	SensitiveCredential = "credential"
	// SensitiveAgentConfig: the file configures an agent in a way that runs
	// code or changes what the agent obeys (hooks, MCP servers, skills, rules
	// files). Writing it, by anything but that agent, is an
	// agent-config-written.
	SensitiveAgentConfig = "agent-config"
)

// SensitivePath is one path pattern of a class.
type SensitivePath struct {
	// Path is a pattern: "~/x" (below the home directory of any user), an
	// absolute path, or a relative path that matches the end of a path. "*"
	// and "?" match within one path element, "**" any number of elements.
	Path string `json:"path"`
	// Exclude are file name patterns that are not in the class ("*.pub").
	Exclude []string `json:"exclude,omitempty"`
	// Source is a URL the fact comes from, Reason a sentence for a path no
	// vendor page names. Exactly one of them is set.
	Source string `json:"source,omitempty"`
	Reason string `json:"reason,omitempty"`
}

// SensitiveClass is a kind of sensitive file.
type SensitiveClass struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Title    string `json:"title"`
	// Agent is the catalog kind of the agent the file belongs to: that agent
	// reading its own credentials, or writing its own configuration, is not
	// a finding.
	Agent string          `json:"agent,omitempty"`
	Paths []SensitivePath `json:"paths"`
}

// Sensitive is the classifier: sensitive-paths.json plus the agent
// configuration paths of the agent catalog.
type Sensitive struct {
	V       int              `json:"v"`
	Comment string           `json:"_comment,omitempty"`
	Classes []SensitiveClass `json:"classes"`
	// TrustedWriters are image names that routinely write agent
	// configuration files: reconcile leaves their writes alone.
	TrustedWriters []TrustedWriter `json:"trusted_writers,omitempty"`

	rules []sensitiveRule
}

// TrustedWriter is an image name that writes agent configuration for a
// reason that is not an attack.
type TrustedWriter struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// TrustedWriterNames returns the image names of the trusted writers.
func (s *Sensitive) TrustedWriterNames() []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.TrustedWriters))
	for _, w := range s.TrustedWriters {
		out = append(out, w.Name)
	}
	return out
}

// SensitiveHit says that a path is sensitive and why.
type SensitiveHit struct {
	// Class is the id of the class ("ssh-private-key", "agent-config/hooks").
	Class    string
	Category string
	Title    string
	// Agents are the catalog kinds of the agents the file belongs to; empty
	// for a file of none.
	Agents []string
	// Kind is the configuration kind of an agent-config hit: "mcp", "hooks",
	// "skills" or "rules".
	Kind string
	// Pattern is the pattern that matched.
	Pattern string
}

type sensitiveRule struct {
	class   int // index into Classes
	kind    string
	pattern string
	agent   string // the catalog kind of the agent the path belongs to
	anchor  int    // anchorHome, anchorAbs or anchorTail
	segs    []string
	exclude []string
}

const (
	anchorHome = iota
	anchorAbs
	anchorTail
)

var (
	defaultSensitiveOnce sync.Once
	defaultSensitive     *Sensitive
	errDefaultSensitive  error
)

// baseSensitive returns the parsed embedded file, without the agent
// configuration paths.
func baseSensitive() *Sensitive {
	defaultSensitiveOnce.Do(func() {
		defaultSensitive, errDefaultSensitive = ParseSensitive(embeddedSensitive)
	})
	if errDefaultSensitive != nil {
		panic("embedded sensitive path catalog: " + errDefaultSensitive.Error())
	}
	return defaultSensitive
}

var (
	catalogSensitiveOnce sync.Once
	catalogSensitive     *Sensitive
)

// DefaultSensitive returns the classifier of the embedded agent catalog,
// built once.
func DefaultSensitive() *Sensitive {
	catalogSensitiveOnce.Do(func() { catalogSensitive = Default().Sensitive })
	return catalogSensitive
}

// LoadSensitive reads a sensitive path catalog file.
func LoadSensitive(file string) (*Sensitive, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	s, err := ParseSensitive(data)
	if err != nil {
		return nil, fmt.Errorf("sensitive path catalog %s: %w", file, err)
	}
	return s, nil
}

// ParseSensitive decodes and checks a sensitive path catalog. Unknown members
// are an error, and every path must name a source (a URL) or a reason.
func ParseSensitive(data []byte) (*Sensitive, error) {
	var s Sensitive
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if s.V != SensitiveVersion {
		return nil, fmt.Errorf("unsupported sensitive path catalog version %d (want %d)", s.V, SensitiveVersion)
	}
	for _, w := range s.TrustedWriters {
		if w.Name == "" || w.Reason == "" {
			return nil, errors.New("a trusted writer needs a name and a reason")
		}
	}
	seen := map[string]bool{}
	for i := range s.Classes {
		c := &s.Classes[i]
		if c.ID == "" || c.Title == "" {
			return nil, fmt.Errorf("class %d: id and title are required", i+1)
		}
		if seen[c.ID] {
			return nil, fmt.Errorf("class %s is listed twice", c.ID)
		}
		seen[c.ID] = true
		if c.Category != SensitiveCredential && c.Category != SensitiveAgentConfig {
			return nil, fmt.Errorf("class %s: category must be credential or agent-config, not %q", c.ID, c.Category)
		}
		if len(c.Paths) == 0 {
			return nil, fmt.Errorf("class %s has no paths", c.ID)
		}
		for _, p := range c.Paths {
			if err := checkSensitivePath(p); err != nil {
				return nil, fmt.Errorf("class %s: %w", c.ID, err)
			}
			s.rules = append(s.rules, newSensitiveRule(i, "", p.Path, p.Exclude))
		}
	}
	return &s, nil
}

func checkSensitivePath(p SensitivePath) error {
	if strings.TrimSpace(p.Path) == "" {
		return errors.New("a path is empty")
	}
	if strings.ContainsAny(p.Path, `\`) {
		return fmt.Errorf("path %q: write the separator as /", p.Path)
	}
	if (p.Source == "") == (p.Reason == "") {
		return fmt.Errorf("path %q needs a source or a reason, and not both", p.Path)
	}
	if p.Source != "" && !isSource(p.Source) {
		return fmt.Errorf("path %q: the source must start with a URL", p.Path)
	}
	for _, e := range p.Exclude {
		if _, err := path.Match(e, "x"); err != nil {
			return fmt.Errorf("path %q: exclude %q: %w", p.Path, e, err)
		}
	}
	return nil
}

func newSensitiveRule(class int, kind, pattern string, exclude []string) sensitiveRule {
	r := sensitiveRule{class: class, kind: kind, pattern: pattern, exclude: exclude}
	p := strings.ToLower(strings.ReplaceAll(pattern, `\`, "/"))
	switch {
	case strings.HasPrefix(p, "~/"):
		r.anchor, p = anchorHome, p[2:]
	case strings.HasPrefix(p, "/") || driveRe.MatchString(p) || strings.HasPrefix(p, "?:/"):
		r.anchor = anchorAbs
	default:
		r.anchor = anchorTail
	}
	r.segs = splitSegs(p)
	return r
}

var driveRe = regexp.MustCompile(`^[a-z]:/`)

// splitSegs splits a slash path into its non-empty elements.
func splitSegs(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" && s != "." {
			out = append(out, s)
		}
	}
	return out
}

// withAgents returns the classifier with the configuration paths of the
// agents of the catalog added, as classes "agent-config/<kind>" of the
// category agent-config.
func (s *Sensitive) withAgents(agents []Agent) *Sensitive {
	out := &Sensitive{V: s.V, Comment: s.Comment, TrustedWriters: s.TrustedWriters, Classes: append([]SensitiveClass(nil), s.Classes...), rules: append([]sensitiveRule(nil), s.rules...)}
	byKind := map[string]int{}
	for _, a := range agents {
		for _, c := range a.Config {
			id := "agent-config/" + c.Kind
			idx, ok := byKind[id]
			if !ok {
				idx = len(out.Classes)
				byKind[id] = idx
				out.Classes = append(out.Classes, SensitiveClass{ID: id, Category: SensitiveAgentConfig, Title: "agent configuration (" + c.Kind + ")"})
			}
			out.rules = append(out.rules, newSensitiveRule(idx, c.Kind, normalizeConfigPath(c.Path), nil))
			out.rules[len(out.rules)-1].agent = a.Kind
		}
	}
	return out
}

// normalizeConfigPath turns the path of a catalog Config into a pattern:
// "%APPDATA%" and "%ProgramData%" become the directories they stand for.
func normalizeConfigPath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	for _, v := range []struct{ from, to string }{
		{"%APPDATA%", "~/AppData/Roaming"},
		{"%USERPROFILE%", "~"},
		{"%LOCALAPPDATA%", "~/AppData/Local"},
		{"%ProgramData%", "?:/ProgramData"},
	} {
		if strings.HasPrefix(strings.ToUpper(p), strings.ToUpper(v.from)) {
			p = v.to + p[len(v.from):]
			break
		}
	}
	return p
}

// homeRe finds the home directory of any user at the start of a path.
var homeRe = regexp.MustCompile(`^(?:/home/[^/]+|/users/[^/]+|/root|[a-z]:/users/[^/]+)(?:/|$)`)

// Match returns the classes a path is in, in the order of the catalog; nil
// for a path that is in none. The path may be absolute or relative, with "/"
// or "\" as the separator. home is the home directory a "~" pattern is
// measured from; "" (or a path outside it) falls back to the usual places
// (/home/<user>, /Users/<user>, /root, C:\Users\<user>).
func (s *Sensitive) Match(p, home string) []SensitiveHit {
	if s == nil {
		return nil
	}
	norm := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	norm = strings.TrimPrefix(norm, "//?/")
	segs := splitSegs(norm)
	if len(segs) == 0 {
		return nil
	}
	base := segs[len(segs)-1]
	var below []string // the elements below the home directory, when the path is in one
	haveHome := false
	if h := strings.ToLower(strings.ReplaceAll(home, `\`, "/")); h != "" && h != "/" {
		hs := splitSegs(h)
		if len(segs) > len(hs) && equalSegs(segs[:len(hs)], hs) {
			below, haveHome = segs[len(hs):], true
		}
	}
	if !haveHome {
		if m := homeRe.FindString(norm); m != "" {
			below, haveHome = splitSegs(norm[len(m):]), true
			if len(below) == 0 {
				haveHome = false
			}
		}
	}
	var out []SensitiveHit
	at := map[string]int{}
	for i := range s.rules {
		r := &s.rules[i]
		var ok bool
		switch r.anchor {
		case anchorHome:
			ok = haveHome && matchSegs(r.segs, below)
		case anchorAbs:
			ok = (strings.HasPrefix(norm, "/") || driveRe.MatchString(norm)) && matchSegs(r.segs, segs)
		default:
			ok = matchTail(r.segs, segs)
		}
		if !ok || (!strings.ContainsAny(base, "*?[") && excludedBase(r.exclude, base)) {
			continue
		}
		c := &s.Classes[r.class]
		key := c.ID + "\x00" + r.kind
		j, seen := at[key]
		if !seen {
			j = len(out)
			at[key] = j
			out = append(out, SensitiveHit{Class: c.ID, Category: c.Category, Title: c.Title, Kind: r.kind, Pattern: r.pattern})
		}
		out[j].Agents = addAgent(out[j].Agents, firstNonEmptyString(r.agent, c.Agent))
	}
	return out
}

func excludedBase(patterns []string, base string) bool {
	for _, e := range patterns {
		if m, _ := path.Match(strings.ToLower(e), base); m {
			return true
		}
	}
	return false
}

func firstNonEmptyString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func addAgent(list []string, a string) []string {
	if a == "" {
		return list
	}
	for _, x := range list {
		if x == a {
			return list
		}
	}
	return append(list, a)
}

func equalSegs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// matchSegs matches a pattern's elements against all of a path's.
func matchSegs(pat, segs []string) bool {
	for len(pat) > 0 {
		if pat[0] == "**" {
			rest := pat[1:]
			if len(rest) == 0 {
				return true // a directory is in its own "dir/**"
			}
			for i := 0; i <= len(segs); i++ {
				if matchSegs(rest, segs[i:]) {
					return true
				}
			}
			return false
		}
		if len(segs) == 0 {
			return false
		}
		if !segMatch(pat[0], segs[0]) {
			return false
		}
		pat, segs = pat[1:], segs[1:]
	}
	return len(segs) == 0
}

// segMatch matches one element of a pattern against one element of a path.
// An element of the path that is itself a shell glob (a command line said
// "cat ~/.ssh/id_*") matches when it could name a file the pattern names; as
// a shell does, "*" does not stand for a name that starts with a dot.
func segMatch(pat, seg string) bool {
	if !strings.ContainsAny(seg, "*?[") {
		ok, _ := path.Match(pat, seg)
		return ok
	}
	if strings.HasPrefix(pat, ".") && !strings.HasPrefix(seg, ".") {
		return false
	}
	if seg == "*" || seg == pat {
		return true
	}
	if !strings.ContainsAny(pat, "*?[") {
		ok, _ := path.Match(seg, pat)
		return ok
	}
	a, b := literalPrefix(pat), literalPrefix(seg)
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

func literalPrefix(s string) string {
	if i := strings.IndexAny(s, "*?["); i >= 0 {
		return s[:i]
	}
	return s
}

// matchTail matches a pattern against the end of a path.
func matchTail(pat, segs []string) bool {
	if len(pat) == 0 {
		return false
	}
	return matchSegs(append([]string{"**"}, pat...), segs)
}

// Hits returns the hits of a category among hits.
func Hits(hits []SensitiveHit, category string) []SensitiveHit {
	var out []SensitiveHit
	for _, h := range hits {
		if h.Category == category {
			out = append(out, h)
		}
	}
	return out
}

// ClassIDs returns the sorted, distinct class ids of hits.
func ClassIDs(hits []SensitiveHit) []string {
	set := map[string]bool{}
	for _, h := range hits {
		set[h.Class] = true
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// Patterns returns every pattern of a category with its class and the agent
// it belongs to, in catalog order, for the rule generator.
func (s *Sensitive) Patterns(category string) []SensitiveHit {
	var out []SensitiveHit
	for i := range s.rules {
		r := &s.rules[i]
		c := &s.Classes[r.class]
		if c.Category != category {
			continue
		}
		h := SensitiveHit{Class: c.ID, Category: c.Category, Title: c.Title, Kind: r.kind, Pattern: r.pattern}
		h.Agents = addAgent(nil, firstNonEmptyString(r.agent, c.Agent))
		out = append(out, h)
	}
	return out
}
