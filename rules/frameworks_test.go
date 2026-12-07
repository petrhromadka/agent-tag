package rules_test

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/framework"
)

// readPinned reads a pinned OWASP list of rules/testdata: "id<TAB>name" per line.
func readPinned(t *testing.T, name string) map[string]string {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		id, title, ok := strings.Cut(sc.Text(), "\t")
		if !ok || id == "" || title == "" {
			t.Fatalf("%s: bad line %q", name, sc.Text())
		}
		if _, dup := out[id]; dup {
			t.Fatalf("%s: %s twice", name, id)
		}
		out[id] = title
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// plain compares titles the way the sources write them: OWASP spells the same title with "&" in
// one document and "and" in another.
func plain(s string) string { return strings.ReplaceAll(s, "&", "and") }

// TestFrameworksOWASPIDsArePinned checks the three OWASP lists of rules/frameworks.json against the
// lists pinned in rules/testdata (copied from the OWASP pages named in testdata/README.md): the
// ids and their titles are the same, and no entry of any verdict, reason, finding or rule names an
// OWASP id outside them. A mistyped ASI11 fails here.
func TestFrameworksOWASPIDsArePinned(t *testing.T) {
	d := framework.Default()
	lists := []struct {
		name   string
		file   string
		items  map[string]string
		pick   func(framework.Refs) []string
		source string
	}{
		{"owasp_agentic", "owasp-agentic-2026.tsv", d.Items.Agentic, func(r framework.Refs) []string { return r.Agentic }, "owasp_agentic"},
		{"owasp_llm", "owasp-llm-2025.tsv", d.Items.LLM, func(r framework.Refs) []string { return r.LLM }, "owasp_llm"},
		{"owasp_nhi", "owasp-nhi-2025.tsv", d.Items.NHI, func(r framework.Refs) []string { return r.NHI }, "owasp_nhi"},
	}
	for _, l := range lists {
		pinned := readPinned(t, l.file)
		if len(pinned) != 10 {
			t.Fatalf("%s has %d ids, an OWASP Top 10 has 10", l.file, len(pinned))
		}
		for id, title := range l.items {
			p, ok := pinned[id]
			switch {
			case !ok:
				t.Errorf("%s: %s is not in the pinned list %s", l.name, id, l.file)
			case plain(p) != plain(title):
				t.Errorf("%s: %s is titled %q in the data and %q in %s", l.name, id, title, p, l.file)
			}
		}
		for id := range pinned {
			if _, ok := l.items[id]; !ok {
				t.Errorf("%s: %s of %s is not in items", l.name, id, l.file)
			}
			if _, ok := d.Coverage[l.name][id]; !ok {
				t.Errorf("%s: %s of %s has no coverage entry", l.name, id, l.file)
			}
		}
		for id := range d.Coverage[l.name] {
			if _, ok := pinned[id]; !ok {
				t.Errorf("%s: coverage entry %s is not in the pinned list %s", l.name, id, l.file)
			}
		}
		if d.Sources[l.source].Release == "" {
			t.Errorf("sources.%s has no release", l.source)
		}
		for _, group := range []map[string]framework.Entry{d.Verdicts, d.Reasons, d.Findings, d.Rules} {
			for key, e := range group {
				for _, id := range l.pick(e.Refs) {
					if _, ok := pinned[id]; !ok {
						t.Errorf("%s names %s, which is not in the pinned list %s", key, id, l.file)
					}
				}
			}
		}
	}
}

// TestFrameworksOsqueryIDs checks that every query of the osquery pack names its framework ids in
// its description, the ones of its entry in rules/frameworks.json and no others.
func TestFrameworksOsqueryIDs(t *testing.T) {
	data, err := os.ReadFile("osquery/agent-tag.conf")
	if err != nil {
		t.Fatal(err)
	}
	var pack struct {
		Queries map[string]struct {
			Description string `json:"description"`
		} `json:"queries"`
	}
	if err := json.Unmarshal(data, &pack); err != nil {
		t.Fatal(err)
	}
	if len(pack.Queries) == 0 {
		t.Fatal("the pack has no query")
	}
	d := framework.Default()
	names := make([]string, 0, len(pack.Queries))
	for name := range pack.Queries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		entry, ok := d.Rule("osquery/agent-tag.conf#" + name)
		if !ok || entry.IsZero() {
			t.Errorf("query %s has no entry with ids in rules/frameworks.json", name)
			continue
		}
		_, ids, found := strings.Cut(pack.Queries[name].Description, " Framework ids: ")
		if !found {
			t.Errorf("query %s: the description names no framework id", name)
			continue
		}
		if want := strings.Join(entry.IDs(), " ") + "."; ids != want {
			t.Errorf("query %s: the description ends with %q, the entry says %q (run go run ./cmd/rulegen)", name, ids, want)
		}
	}
}

// TestFrameworksWazuhEnforcedRules checks the framework ids that the Wazuh rules for 'enforced'
// records carry in their <info> line: every rule of the group agent_tag_enforced has one, each id
// is one the data knows, and the ids are those of the Wazuh entry of rules/frameworks.json.
func TestFrameworksWazuhEnforcedRules(t *testing.T) {
	var file struct {
		Rules []struct {
			ID    string `xml:"id,attr"`
			Group string `xml:"group"`
			SID   string `xml:"if_sid"`
			Infos []struct {
				Type string `xml:"type,attr"`
				Text string `xml:",chardata"`
			} `xml:"info"`
		} `xml:"rule"`
	}
	if err := xml.Unmarshal([]byte(read(t, "wazuh/agent-tag_rules.xml")), &file); err != nil {
		t.Fatal(err)
	}
	d := framework.Default()
	entry, ok := d.Rule("wazuh/agent-tag_rules.xml")
	if !ok {
		t.Fatal("no entry for the Wazuh rules in rules/frameworks.json")
	}
	allowed := map[string]bool{}
	for _, id := range entry.IDs() {
		allowed[id] = true
	}
	n := 0
	for _, r := range file.Rules {
		if !strings.Contains(r.Group, "agent_tag_enforced") {
			continue
		}
		n++
		var ids string
		for _, in := range r.Infos {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(in.Text), "Framework ids: "); ok && in.Type == "text" {
				ids = rest
			}
		}
		if ids == "" {
			t.Errorf("rule %s: no <info type=\"text\">Framework ids: ...</info> line", r.ID)
			continue
		}
		for _, id := range strings.Fields(ids) {
			switch {
			case d.Name(id) == "":
				t.Errorf("rule %s: %s is not an id of rules/frameworks.json", r.ID, id)
			case !allowed[id]:
				t.Errorf("rule %s: %s is not among the ids of the Wazuh entry of rules/frameworks.json", r.ID, id)
			}
		}
	}
	if n < 4 {
		t.Errorf("found %d rules of the group agent_tag_enforced, want at least 4 (100818, 100819, 100821, 100822)", n)
	}
}
