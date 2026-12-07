package framework_test

import (
	"bufio"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/framework"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

const root = "../.."

// goConsts returns the string constants of the Go files of dir (without the
// tests) whose name starts with one of the prefixes, as name -> value.
func goConsts(t *testing.T, dir string, prefixes ...string) map[string]string {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob(filepath.Join(root, dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files in %s: %v", dir, err)
	}
	out := map[string]string{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					for _, p := range prefixes {
						if strings.HasPrefix(name.Name, p) {
							v, _ := strconv.Unquote(lit.Value)
							out[name.Name] = v
						}
					}
				}
			}
		}
	}
	return out
}

var codeRe = regexp.MustCompile(`^[a-z][a-z0-9]*(?:[-:][a-z0-9]+)*$`)

// TestEveryCodeIsMapped fails for a reason code, a gateway denial, an
// inventory reason or a finding that the Go code defines and the mapping does
// not know: a new code needs ids (or an "unmapped" entry that says why it
// cannot have any) the day it is added.
func TestEveryCodeIsMapped(t *testing.T) {
	d := framework.Default()
	type src struct {
		dir      string
		prefixes []string
		finding  bool
	}
	var codes = map[string]string{} // code -> where it is defined
	var findings = map[string]string{}
	for _, s := range []src{
		{"internal/reconcile", []string{"Reason"}, false},
		{"internal/reconcile", []string{"Finding"}, true},
		{"gateway", []string{"Reason", "PolicyReason", "Deny"}, false},
		{"internal/enforce", []string{"Reason"}, false},
	} {
		for name, v := range goConsts(t, s.dir, s.prefixes...) {
			if !codeRe.MatchString(v) {
				continue // a header name, a prefix such as "binding-mismatch:"
			}
			if s.finding {
				findings[v] = s.dir + "." + name
			} else {
				codes[v] = s.dir + "." + name
			}
		}
	}
	if len(codes) < 40 || len(findings) < 8 {
		t.Fatalf("found only %d codes and %d findings: has the scan broken?", len(codes), len(findings))
	}
	for code, where := range codes {
		_, mapped := d.Reasons[code]
		_, unmapped := d.Unmapped[code]
		if !mapped && !unmapped {
			t.Errorf("%s: reason code %q has no entry in rules/frameworks.json (reasons, or unmapped with the reason why)", where, code)
		}
	}
	for f, where := range findings {
		if _, ok := d.Findings[f]; !ok {
			t.Errorf("%s: finding %q has no entry in rules/frameworks.json", where, f)
		}
	}
	for _, v := range []string{reconcile.Untagged, reconcile.OtherOwner, reconcile.ClaimInvalid} {
		if d.Verdicts[v].IsZero() {
			t.Errorf("verdict %q has no ids", v)
		}
	}
	if _, ok := d.Unmapped[reconcile.Verified]; !ok {
		t.Errorf("verdict %q is neither mapped nor listed as unmapped", reconcile.Verified)
	}
}

// TestBindingKinds fails for a binding kind that reconcile can report and the
// mapping lacks.
func TestBindingKinds(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, "internal/reconcile/verify.go"))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, m := range regexp.MustCompile(`return "([a-z]+)", (?:sprintf|binding\.|"|why)`).FindAllStringSubmatch(string(b), -1) {
		kinds[m[1]] = true
	}
	for _, k := range []string{"host", "user", "exe", "launch", "mode"} {
		if !kinds[k] {
			t.Errorf("verify.go no longer returns the binding kind %q: update this test", k)
		}
	}
	d := framework.Default()
	for k := range kinds {
		code := reconcile.ReasonBinding + k
		if len(d.Reason(code).IDs()) == 0 {
			t.Errorf("binding kind %q has no ids: add %q to reasons", k, code)
		}
	}
}

// TestEntriesHaveIDs: every verdict, reason, finding and rule has at least one
// id, and an unmapped code is not also mapped.
func TestEntriesHaveIDs(t *testing.T) {
	d := framework.Default()
	check := func(kind string, m map[string]framework.Entry) {
		for k, e := range m {
			if len(e.IDs()) == 0 {
				t.Errorf("%s %q has no framework id", kind, k)
			}
		}
	}
	check("verdict", d.Verdicts)
	check("reason", d.Reasons)
	check("finding", d.Findings)
	check("rule", d.Rules)
	for k, why := range d.Unmapped {
		if strings.TrimSpace(why) == "" {
			t.Errorf("unmapped %q says nothing about why", k)
		}
		if _, ok := d.Reasons[k]; ok {
			t.Errorf("%q is both mapped and unmapped", k)
		}
		if _, ok := d.Findings[k]; ok {
			t.Errorf("%q is both mapped and unmapped", k)
		}
	}
}

// TestATLASIDsArePinned checks the ATLAS ids against the pinned list of
// release v2026.11 (rules/testdata/atlas-v2026.11.tsv): an id that is not in
// the release, a changed name or tactic, and an id the data lists and no entry
// uses all fail.
func TestATLASIDsArePinned(t *testing.T) {
	type rec struct {
		kind, name string
		tactics    []string
	}
	pinned := map[string]rec{}
	f, err := os.Open(filepath.Join(root, "rules/testdata/atlas-v2026.11.tsv"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), "\t")
		if len(p) != 4 {
			t.Fatalf("bad line %q", sc.Text())
		}
		r := rec{kind: p[0], name: p[2]}
		if p[3] != "" {
			r.tactics = strings.Split(p[3], ",")
		}
		pinned[p[1]] = r
	}
	if len(pinned) != 295 {
		t.Fatalf("the pinned list has %d ids, want 295 (235 techniques, 44 mitigations, 16 tactics)", len(pinned))
	}

	d := framework.Default()
	if d.Sources["atlas"].Release != "v2026.11" {
		t.Errorf("sources.atlas.release = %q, the pinned list is v2026.11", d.Sources["atlas"].Release)
	}
	for id, tech := range d.Items.ATLAS.Techniques {
		p, ok := pinned[id]
		switch {
		case !ok || p.kind != "technique":
			t.Errorf("technique %s is not in ATLAS v2026.11", id)
		case p.name != tech.Name:
			t.Errorf("technique %s is named %q in the data and %q in ATLAS v2026.11", id, tech.Name, p.name)
		case !reflect.DeepEqual(p.tactics, tech.Tactics):
			t.Errorf("technique %s has tactics %v in the data and %v in ATLAS v2026.11", id, tech.Tactics, p.tactics)
		}
		for _, ta := range tech.Tactics {
			if d.Items.ATLAS.Tactics[ta] == "" {
				t.Errorf("technique %s names tactic %s, which items.atlas.tactics lacks", id, ta)
			}
		}
	}
	for id, name := range d.Items.ATLAS.Mitigations {
		if p, ok := pinned[id]; !ok || p.kind != "mitigation" || p.name != name {
			t.Errorf("mitigation %s %q does not match ATLAS v2026.11", id, name)
		}
	}
	for id, name := range d.Items.ATLAS.Tactics {
		if p, ok := pinned[id]; !ok || p.kind != "tactic" || p.name != name {
			t.Errorf("tactic %s %q does not match ATLAS v2026.11", id, name)
		}
	}

	used := map[string]bool{}
	for _, m := range []map[string]framework.Entry{d.Verdicts, d.Reasons, d.Findings, d.Rules} {
		for _, e := range m {
			for _, id := range e.ATLAS {
				used[id] = true
			}
			for _, id := range e.Mitigations {
				used[id] = true
			}
		}
	}
	for id := range d.Items.ATLAS.Techniques {
		if !used[id] {
			t.Errorf("technique %s is in items and no entry uses it: remove it", id)
		}
	}
	for id := range d.Items.ATLAS.Mitigations {
		if !used[id] {
			t.Errorf("mitigation %s is in items and no entry uses it: remove it", id)
		}
	}
	// Every tactic is the tactic of a technique that an entry uses.
	wantTactic := map[string]bool{}
	for id := range d.Items.ATLAS.Techniques {
		for _, ta := range d.Items.ATLAS.Techniques[id].Tactics {
			wantTactic[ta] = true
		}
	}
	for id := range d.Items.ATLAS.Tactics {
		if !wantTactic[id] {
			t.Errorf("tactic %s is in items and no technique of the data has it", id)
		}
	}
}

// TestOWASPItems checks the three OWASP lists and the coverage table that
// docs/threat-model.md is generated from.
func TestOWASPItems(t *testing.T) {
	d := framework.Default()
	lists := map[string]struct {
		items map[string]string
		re    *regexp.Regexp
	}{
		"owasp_agentic": {d.Items.Agentic, regexp.MustCompile(`^ASI(0[1-9]|10)$`)},
		"owasp_llm":     {d.Items.LLM, regexp.MustCompile(`^LLM(0[1-9]|10):2025$`)},
		"owasp_nhi":     {d.Items.NHI, regexp.MustCompile(`^NHI([1-9]|10):2025$`)},
	}
	for name, l := range lists {
		if len(l.items) != 10 {
			t.Errorf("%s has %d items, the list has 10", name, len(l.items))
		}
		cov := d.Coverage[name]
		for id, title := range l.items {
			if !l.re.MatchString(id) || title == "" {
				t.Errorf("%s: bad item %q %q", name, id, title)
			}
			c, ok := cov[id]
			if !ok {
				t.Errorf("%s: %s has no coverage entry", name, id)
				continue
			}
			switch c.Level {
			case framework.CoverFull, framework.CoverPartial, framework.CoverNone:
			default:
				t.Errorf("%s: %s has coverage level %q", name, id, c.Level)
			}
			if len(c.Note) < 30 {
				t.Errorf("%s: %s has no real coverage note", name, id)
			}
		}
		if len(cov) != len(l.items) {
			t.Errorf("%s: %d coverage entries for %d items", name, len(cov), len(l.items))
		}
	}
}

var ruleExt = map[string]bool{".yml": true, ".kql": true, ".ndjson": true, ".txt": true, ".xml": true, ".conf": true, ".json": true, ".tf": true}

// TestEveryRuleFileIsMapped fails for a file below rules/ that is neither a
// mapped rule nor a listed support file, and for an entry that names a file or
// an Elastic rule id that does not exist.
func TestEveryRuleFileIsMapped(t *testing.T) {
	d := framework.Default()
	rulesDir := filepath.Join(root, "rules")
	have := map[string]bool{}
	err := filepath.WalkDir(rulesDir, func(path string, e os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			if e.Name() == "testdata" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(rulesDir, path)
		rel = filepath.ToSlash(rel)
		if !ruleExt[filepath.Ext(rel)] || rel == "frameworks.json" || !strings.Contains(rel, "/") {
			return nil
		}
		have[rel] = true
		if strings.HasSuffix(rel, ".ndjson") {
			for _, id := range elasticRuleIDs(t, path) {
				if _, ok := d.Rule(rel + "#" + id); !ok {
					t.Errorf("Elastic rule %q of %s has no entry %q in rules/frameworks.json", id, rel, rel+"#"+id)
				}
			}
			return nil
		}
		if strings.HasSuffix(rel, ".conf") {
			// An osquery pack has one entry per query, "osquery/agent-tag.conf#<query>".
			for _, q := range osqueryNames(t, path) {
				if _, ok := d.Rule(rel + "#" + q); !ok {
					t.Errorf("osquery query %q of %s has no entry %q in rules/frameworks.json", q, rel, rel+"#"+q)
				}
			}
			return nil
		}
		_, mapped := d.Rule(rel)
		_, support := d.Support[rel]
		switch {
		case mapped && support:
			t.Errorf("%s is both a rule and a support file", rel)
		case !mapped && !support:
			t.Errorf("%s has no entry in rules/frameworks.json (rules, or support with the reason why it is not a rule)", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range d.RuleKeys() {
		file, id, _ := strings.Cut(k, "#")
		if !have[file] {
			t.Errorf("rules entry %q names a file that does not exist", k)
			continue
		}
		if id != "" {
			found := false
			ids := elasticRuleIDs
			if strings.HasSuffix(file, ".conf") {
				ids = osqueryNames
			}
			for _, got := range ids(t, filepath.Join(rulesDir, filepath.FromSlash(file))) {
				found = found || got == id
			}
			if !found {
				t.Errorf("rules entry %q: the file has no rule or query with that id", k)
			}
		}
	}
	for k := range d.Support {
		if !have[k] {
			t.Errorf("support entry %q names a file that does not exist", k)
		}
	}
}

// osqueryNames returns the names of the queries of an osquery pack.
func osqueryNames(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Queries map[string]json.RawMessage `json:"queries"`
	}
	if err := json.Unmarshal(b, &pack); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var names []string
	for q := range pack.Queries {
		names = append(names, q)
	}
	sort.Strings(names)
	return names
}

func elasticRuleIDs(t *testing.T, path string) []string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r struct {
			RuleID string `json:"rule_id"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil || r.RuleID == "" {
			continue
		}
		ids = append(ids, r.RuleID)
	}
	return ids
}

func TestVerdictLookup(t *testing.T) {
	d := framework.Default()
	if got := d.Verdict("claim-invalid", "revoked").String(); !strings.Contains(got, "AML.T0012") || !strings.Contains(got, "NHI1:2025") {
		t.Errorf("claim-invalid revoked: %q", got)
	}
	if got := d.Verdict("claim-invalid", "no-such-reason"); !reflect.DeepEqual(got, d.Verdicts["claim-invalid"].Refs) {
		t.Errorf("an unknown reason falls back to the verdict's ids, got %v", got)
	}
	if got := d.Verdict("untagged", ""); got.IsZero() {
		t.Error("untagged has no ids")
	}
	if got := d.Verdict("verified", ""); !got.IsZero() {
		t.Errorf("verified has ids %v", got)
	}
}

func TestUnionOrdersNumbers(t *testing.T) {
	u := framework.Union(
		framework.Refs{NHI: []string{"NHI10:2025", "NHI5:2025"}, Agentic: []string{"ASI10", "ASI02"}, ATLAS: []string{"AML.T0034.002", "AML.T0034"}},
		framework.Refs{NHI: []string{"NHI5:2025", "NHI1:2025"}, Agentic: []string{"ASI02"}},
	)
	want := framework.Refs{NHI: []string{"NHI1:2025", "NHI5:2025", "NHI10:2025"}, Agentic: []string{"ASI02", "ASI10"}, ATLAS: []string{"AML.T0034", "AML.T0034.002"}}
	if !reflect.DeepEqual(u, want) {
		t.Errorf("Union = %+v, want %+v", u, want)
	}
	if got := u.String(); got != "AML.T0034 AML.T0034.002 ASI02 ASI10 NHI1:2025 NHI5:2025 NHI10:2025" {
		t.Errorf("String = %q", got)
	}
	if framework.URL("AML.T0074") != "https://atlas.mitre.org/techniques/AML.T0074" || framework.URL("AML.M0013") != "https://atlas.mitre.org/mitigations/AML.M0013" || framework.URL("ASI03") != "" {
		t.Error("URL")
	}
}

func TestLabels(t *testing.T) {
	d := framework.Default()
	got := d.Labels(framework.Refs{ATLAS: []string{"AML.T0074"}, Agentic: []string{"ASI03"}, LLM: []string{"LLM06:2025"}, NHI: []string{"NHI5:2025"}})
	want := []string{"AML.T0074 Masquerading", "ASI03 Identity and Privilege Abuse", "LLM06:2025 Excessive Agency", "NHI5:2025 Overprivileged NHI"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Labels = %v, want %v", got, want)
	}
	var keys []string
	for _, g := range framework.Groups(framework.Refs{NHI: []string{"NHI1:2025"}, ATLAS: []string{"AML.T0012"}}) {
		keys = append(keys, g.Key)
	}
	if !sort.StringsAreSorted(keys) && !reflect.DeepEqual(keys, []string{"atlas", "owasp_nhi"}) {
		t.Errorf("Groups keys = %v", keys)
	}
}
