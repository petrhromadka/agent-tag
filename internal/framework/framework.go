// Package framework maps what agent-tag reports to threat frameworks: every
// verdict, verdict reason, finding and detection rule has the ids of MITRE
// ATLAS techniques and mitigations, of the OWASP Top 10 for Agentic
// Applications, of the OWASP Top 10 for LLM Applications and of the OWASP
// Non-Human Identities Top 10 that it is evidence of or an answer to. The data
// is one file, rules/frameworks.json, embedded in the binary; the reconcile
// output, the report, the dashboard, the terminal UI and 'go run ./cmd/rulegen'
// all read it through this package, so an auditor or a SOC ticket gets the
// same ids everywhere.
//
// A mapping is not a coverage claim. docs/threat-model.md says, per item, how
// much of it agent-tag covers; the "coverage" member of the data file is the
// source of that table.
package framework

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/petrhromadka/agent-tag/rules"
)

// DataFile is the path of the mapping below rules/.
const DataFile = "frameworks.json"

// Refs are the framework ids of one result. Every list holds ids in the
// framework's own spelling: "AML.T0074", "AML.M0013", "ASI03", "LLM06:2025",
// "NHI5:2025".
type Refs struct {
	// ATLAS are MITRE ATLAS technique ids, sub-techniques included.
	ATLAS []string `json:"atlas,omitempty"`
	// Mitigations are MITRE ATLAS mitigation ids.
	Mitigations []string `json:"atlas_mitigations,omitempty"`
	// Agentic are ids of the OWASP Top 10 for Agentic Applications 2026.
	Agentic []string `json:"owasp_agentic,omitempty"`
	// LLM are ids of the OWASP Top 10 for LLM Applications 2025.
	LLM []string `json:"owasp_llm,omitempty"`
	// NHI are ids of the OWASP Non-Human Identities Top 10 2025.
	NHI []string `json:"owasp_nhi,omitempty"`
}

// IsZero reports whether no framework id is set.
func (r Refs) IsZero() bool {
	return len(r.ATLAS)+len(r.Mitigations)+len(r.Agentic)+len(r.LLM)+len(r.NHI) == 0
}

// IDs returns every id, ATLAS techniques first, then ATLAS mitigations, the
// agentic, the LLM and the NHI ids, each list in its own order.
func (r Refs) IDs() []string {
	out := make([]string, 0, len(r.ATLAS)+len(r.Mitigations)+len(r.Agentic)+len(r.LLM)+len(r.NHI))
	out = append(out, r.ATLAS...)
	out = append(out, r.Mitigations...)
	out = append(out, r.Agentic...)
	out = append(out, r.LLM...)
	return append(out, r.NHI...)
}

// String returns the ids separated by spaces, which is how the CSV and the
// terminal UI write them.
func (r Refs) String() string { return strings.Join(r.IDs(), " ") }

// Union returns the ids of all refs, each list without duplicates and in
// id order (numbers compare as numbers).
func Union(refs ...Refs) Refs {
	var u Refs
	merge := func(dst *[]string, src []string) {
		for _, id := range src {
			dup := false
			for _, have := range *dst {
				if have == id {
					dup = true
					break
				}
			}
			if !dup {
				*dst = append(*dst, id)
			}
		}
	}
	for _, r := range refs {
		merge(&u.ATLAS, r.ATLAS)
		merge(&u.Mitigations, r.Mitigations)
		merge(&u.Agentic, r.Agentic)
		merge(&u.LLM, r.LLM)
		merge(&u.NHI, r.NHI)
	}
	for _, l := range []*[]string{&u.ATLAS, &u.Mitigations, &u.Agentic, &u.LLM, &u.NHI} {
		sort.SliceStable(*l, func(i, j int) bool { return idLess((*l)[i], (*l)[j]) })
	}
	return u
}

// idLess orders ids by their letters and then by their numbers, so that
// ASI02 comes before ASI10 and NHI5:2025 before NHI10:2025.
func idLess(a, b string) bool {
	pa, na := splitID(a)
	pb, nb := splitID(b)
	if pa != pb {
		return pa < pb
	}
	for i := 0; i < len(na) && i < len(nb); i++ {
		if na[i] != nb[i] {
			return na[i] < nb[i]
		}
	}
	return len(na) < len(nb)
}

// splitID returns the letters an id starts with and the numbers in it:
// "AML.T0034.002" is ("AML.T", [34 2]), "NHI5:2025" is ("NHI", [5 2025]).
func splitID(id string) (string, []int) {
	i := 0
	for i < len(id) && (id[i] < '0' || id[i] > '9') {
		i++
	}
	prefix := id[:i]
	var nums []int
	n, in := 0, false
	for ; i < len(id); i++ {
		c := id[i]
		if c >= '0' && c <= '9' {
			n, in = n*10+int(c-'0'), true
			continue
		}
		if in {
			nums = append(nums, n)
			n, in = 0, false
		}
	}
	if in {
		nums = append(nums, n)
	}
	return prefix, nums
}

// Entry is the mapping of one verdict, reason, finding or rule: its ids and a
// line that says why they apply.
type Entry struct {
	Refs
	Why string `json:"why"`
}

// Source names a framework release the ids come from.
type Source struct {
	Name    string `json:"name"`
	Release string `json:"release"`
	URL     string `json:"url"`
}

// Technique is an ATLAS technique as the data file keeps it.
type Technique struct {
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
}

// ATLASItems are the ATLAS techniques, mitigations and tactics that the
// mappings use, as the pinned release names them.
type ATLASItems struct {
	Techniques  map[string]Technique `json:"techniques"`
	Mitigations map[string]string    `json:"mitigations"`
	Tactics     map[string]string    `json:"tactics"`
}

// Items are the items of the frameworks that the mappings use.
type Items struct {
	ATLAS   ATLASItems        `json:"atlas"`
	Agentic map[string]string `json:"owasp_agentic"`
	LLM     map[string]string `json:"owasp_llm"`
	NHI     map[string]string `json:"owasp_nhi"`
}

// Coverage levels of the table in docs/threat-model.md.
const (
	CoverFull    = "full"
	CoverPartial = "partial"
	CoverNone    = "none"
)

// Coverage says how much of one item agent-tag covers.
type Coverage struct {
	Level string `json:"level"`
	Note  string `json:"note"`
}

// Data is the content of rules/frameworks.json.
type Data struct {
	Version  int                            `json:"version"`
	About    string                         `json:"about"`
	Sources  map[string]Source              `json:"sources"`
	Items    Items                          `json:"items"`
	Coverage map[string]map[string]Coverage `json:"coverage"`
	Verdicts map[string]Entry               `json:"verdicts"`
	Reasons  map[string]Entry               `json:"reasons"`
	Findings map[string]Entry               `json:"findings"`
	Unmapped map[string]string              `json:"unmapped"`
	Rules    map[string]Entry               `json:"rules"`
	Support  map[string]string              `json:"support"`
}

var (
	once sync.Once
	data *Data
)

// Default returns the mapping that ships in the binary. It panics when the
// embedded file does not parse: a test checks that it does.
func Default() *Data {
	once.Do(func() {
		d, err := Parse(rules.File(DataFile))
		if err != nil {
			panic("framework: " + err.Error())
		}
		data = d
	})
	return data
}

// Parse reads a mapping and checks it hangs together: the version, and that
// every id an entry names is an item of the data file.
func Parse(b []byte) (*Data, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var d Data
	if err := dec.Decode(&d); err != nil {
		return nil, err
	}
	if d.Version != 1 {
		return nil, fmt.Errorf("unsupported version %d", d.Version)
	}
	if err := d.check(); err != nil {
		return nil, err
	}
	for _, m := range []map[string]Entry{d.Verdicts, d.Reasons, d.Findings, d.Rules} {
		for k, e := range m {
			e.Refs = Union(e.Refs) // ids in id order, whatever order the file writes them
			m[k] = e
		}
	}
	return &d, nil
}

// check verifies that every id used is a known item.
func (d *Data) check() error {
	var problems []string
	each := func(kind string, m map[string]Entry) {
		for k, e := range m {
			for _, p := range d.unknown(e.Refs) {
				problems = append(problems, fmt.Sprintf("%s %q: %s", kind, k, p))
			}
			if e.Why == "" {
				problems = append(problems, fmt.Sprintf("%s %q: no why", kind, k))
			}
		}
	}
	each("verdict", d.Verdicts)
	each("reason", d.Reasons)
	each("finding", d.Findings)
	each("rule", d.Rules)
	if len(problems) > 0 {
		sort.Strings(problems)
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

// unknown lists the ids of r that the data file has no item for.
func (d *Data) unknown(r Refs) []string {
	var out []string
	for _, id := range r.ATLAS {
		if _, ok := d.Items.ATLAS.Techniques[id]; !ok {
			out = append(out, "ATLAS technique "+id+" is not in items")
		}
	}
	for _, id := range r.Mitigations {
		if _, ok := d.Items.ATLAS.Mitigations[id]; !ok {
			out = append(out, "ATLAS mitigation "+id+" is not in items")
		}
	}
	for _, id := range r.Agentic {
		if _, ok := d.Items.Agentic[id]; !ok {
			out = append(out, "agentic id "+id+" is not in items")
		}
	}
	for _, id := range r.LLM {
		if _, ok := d.Items.LLM[id]; !ok {
			out = append(out, "LLM id "+id+" is not in items")
		}
	}
	for _, id := range r.NHI {
		if _, ok := d.Items.NHI[id]; !ok {
			out = append(out, "NHI id "+id+" is not in items")
		}
	}
	return out
}

// Verdict returns the ids of a verdict row: for a claim-invalid verdict those
// of its reason (those of the verdict as a whole when the reason is not in
// the data), for the other verdicts those of the verdict. A verified agent
// has none.
func (d *Data) Verdict(verdict, reason string) Refs {
	if reason != "" {
		if e, ok := d.Reasons[reason]; ok {
			return e.Refs
		}
	}
	return d.Verdicts[verdict].Refs
}

// Reason returns the ids of a verdict reason, a gateway denial or an inventory
// reason; empty for a code the data does not know.
func (d *Data) Reason(code string) Refs { return d.Reasons[code].Refs }

// Finding returns the ids of a finding; empty for a name the data does not
// know.
func (d *Data) Finding(name string) Refs { return d.Findings[name].Refs }

// Rule returns the mapping of a rule file, by its path below rules/ ("sigma/
// foreign-agent-tag.yml"); a rule that holds several (an Elastic file) has
// one entry per rule, "elastic/llm-egress.ndjson#<rule_id>".
func (d *Data) Rule(key string) (Entry, bool) {
	e, ok := d.Rules[key]
	return e, ok
}

// RuleKeys returns the keys of the rules, sorted.
func (d *Data) RuleKeys() []string {
	keys := make([]string, 0, len(d.Rules))
	for k := range d.Rules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// RulesOf returns the union of the ids of the rules that live in file (the
// file of a rule has the key, an Elastic rule has "file#rule_id").
func (d *Data) RulesOf(file string) (Refs, bool) {
	var refs []Refs
	for k, e := range d.Rules {
		if k == file || strings.HasPrefix(k, file+"#") {
			refs = append(refs, e.Refs)
		}
	}
	if len(refs) == 0 {
		return Refs{}, false
	}
	return Union(refs...), true
}

// Name returns the name of an id, "" for an id the data does not know.
func (d *Data) Name(id string) string {
	switch {
	case strings.HasPrefix(id, "AML.T"):
		return d.Items.ATLAS.Techniques[id].Name
	case strings.HasPrefix(id, "AML.M"):
		return d.Items.ATLAS.Mitigations[id]
	case strings.HasPrefix(id, "AML.TA"):
		return d.Items.ATLAS.Tactics[id]
	case strings.HasPrefix(id, "ASI"):
		return d.Items.Agentic[id]
	case strings.HasPrefix(id, "LLM"):
		return d.Items.LLM[id]
	case strings.HasPrefix(id, "NHI"):
		return d.Items.NHI[id]
	}
	return ""
}

// Label returns an id with its name, "AML.T0074 Masquerading".
func (d *Data) Label(id string) string {
	if n := d.Name(id); n != "" {
		return id + " " + n
	}
	return id
}

// Labels returns Label of every id of r, in the order of IDs.
func (d *Data) Labels(r Refs) []string {
	ids := r.IDs()
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = d.Label(id)
	}
	return out
}

// URL returns the page of an ATLAS id on atlas.mitre.org, and "" for an id of
// another framework (OWASP publishes one page per list, not per id).
func URL(id string) string {
	switch {
	case strings.HasPrefix(id, "AML.TA"):
		return "https://atlas.mitre.org/tactics/" + id
	case strings.HasPrefix(id, "AML.T"):
		return "https://atlas.mitre.org/techniques/" + id
	case strings.HasPrefix(id, "AML.M"):
		return "https://atlas.mitre.org/mitigations/" + id
	}
	return ""
}

// Group is one framework's ids of a result, for a display that lists them
// under the framework's name.
type Group struct {
	// Key is the member name of the JSON form: "atlas", "atlas_mitigations",
	// "owasp_agentic", "owasp_llm" or "owasp_nhi".
	Key string
	// Name is the framework's name, "MITRE ATLAS technique" for example.
	Name string
	IDs  []string
}

// Groups returns the non-empty lists of r, in a fixed order, under display
// names that are short enough for a detail pane.
func Groups(r Refs) []Group {
	var out []Group
	add := func(key, name string, ids []string) {
		if len(ids) > 0 {
			out = append(out, Group{Key: key, Name: name, IDs: ids})
		}
	}
	add("atlas", "ATLAS technique", r.ATLAS)
	add("atlas_mitigations", "ATLAS mitigation", r.Mitigations)
	add("owasp_agentic", "OWASP Agentic", r.Agentic)
	add("owasp_llm", "OWASP LLM", r.LLM)
	add("owasp_nhi", "OWASP NHI", r.NHI)
	return out
}
