package rules_test

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/cli"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// This file checks the Falcon and Elastic content of v8: the revoked tag id
// rules and the LLM-egress rules. They are never run against a tenant in CI,
// so what can be checked is checked here: every model API host, browser and
// editor of the catalog is in the egress content, every JSON file parses,
// and the revoked-id content names the index, fields and lookup that
// 'agent-tag list --revoked' really writes.

func egressCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Load("../catalog/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.LLMDomains()) == 0 || len(c.Browsers) == 0 || len(c.Editors) == 0 {
		t.Fatalf("the catalog lists %d hosts, %d browsers and %d editors", len(c.LLMDomains()), len(c.Browsers), len(c.Editors))
	}
	return c
}

// ndjson parses every line of a file as a JSON object.
func ndjson(t *testing.T, path string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for i, line := range strings.Split(strings.TrimSpace(read(t, path)), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%s line %d is not a JSON object: %v", path, i+1, err)
		}
		out = append(out, m)
	}
	return out
}

func jsonFile(t *testing.T, path string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(read(t, path)), &m); err != nil {
		t.Fatalf("%s does not parse: %v", path, err)
	}
	return m
}

func str(t *testing.T, where string, m map[string]any, key string) string {
	t.Helper()
	s, ok := m[key].(string)
	if !ok || s == "" {
		t.Fatalf("%s: %q is missing or not a string", where, key)
	}
	return s
}

func TestEgressContentListsEveryHostBrowserAndEditor(t *testing.T) {
	c := egressCatalog(t)
	var names []string
	names = append(names, c.Browsers...)
	names = append(names, c.Editors...)

	falcon := read(t, "crowdstrike/llm-egress.txt")
	for _, h := range c.LLMDomains() {
		if !strings.Contains(falcon, `"`+h+`"`) {
			t.Errorf("crowdstrike/llm-egress.txt: missing host %q (add it to both options, or remove it from the catalog)", h)
		}
	}
	for _, n := range names {
		if !strings.Contains(falcon, `"`+n+`"`) {
			t.Errorf("crowdstrike/llm-egress.txt: missing browser or editor %q", n)
		}
	}
	// Both options list the same names: the legacy copy sits in comments.
	for _, h := range c.LLMDomains() {
		if n := strings.Count(falcon, `"`+h+`"`); n < 2 {
			t.Errorf("crowdstrike/llm-egress.txt: host %q is in %d of the 2 options", h, n)
		}
	}

	// Elastic: every rule of the file carries the full lists. Wildcard hosts
	// are LIKE patterns, the others IN values; process names are lower case.
	rules := ndjson(t, "elastic/llm-egress.ndjson")
	if len(rules) != 2 {
		t.Fatalf("elastic/llm-egress.ndjson has %d rules, want the plain rule and the LOOKUP JOIN variant", len(rules))
	}
	for _, r := range rules {
		id := str(t, "elastic/llm-egress.ndjson", r, "rule_id")
		q := str(t, id, r, "query")
		if r["type"] != "esql" || r["language"] != "esql" {
			t.Errorf("%s: type %v, language %v, want esql", id, r["type"], r["language"])
		}
		for _, h := range c.LLMDomains() {
			if !strings.Contains(q, `"`+h+`"`) {
				t.Errorf("%s: query lacks host %q", id, h)
			}
			if strings.Contains(h, "*") != strings.Contains(q, `LIKE "`+h+`"`) {
				t.Errorf("%s: host %q must be a LIKE pattern if and only if it holds a *", id, h)
			}
		}
		for _, n := range names {
			if !strings.Contains(q, `"`+strings.ToLower(n)+`"`) {
				t.Errorf("%s: query lacks browser or editor %q (lower case)", id, strings.ToLower(n))
			}
		}
		if r["enabled"] != false {
			t.Errorf("%s: a hunting rule must be imported disabled", id)
		}
	}
	if q := rules[1]["query"].(string); !strings.Contains(q, "LOOKUP JOIN agent-tag-verdicts ON host.name, process.pid") {
		t.Errorf("the second rule is not the LOOKUP JOIN variant:\n%s", q)
	}
	if q := rules[0]["query"].(string); strings.Contains(q, "LOOKUP JOIN") {
		t.Error("the first rule must not need the lookup index")
	}
}

// The lookup index of the verdict variant has a field for every column of
// reconcile's lookup.csv, and the Falcon lookup block names the same
// columns.
func TestVerdictLookupFollowsLookupCSV(t *testing.T) {
	field := map[string]string{
		"device": "host.name", "pid": "process.pid", "start": "verdict_start", "verdict": "verdict",
		"reason": "verdict_reason", "tag_id": "tag_id", "owner": "owner", "agent": "agent", "purpose": "purpose", "mine": "mine",
	}
	idx := jsonFile(t, "elastic/verdicts-index.json")
	mapped := mappingFields(t, "elastic/verdicts-index.json", idx["mappings"].(map[string]any))
	falcon := read(t, "crowdstrike/llm-egress.txt")
	if len(reconcile.CSVHeader) != len(field) {
		t.Errorf("lookup.csv has %d columns, the mapping table of this test %d: update the lookup index and the egress content", len(reconcile.CSVHeader), len(field))
	}
	for _, col := range reconcile.CSVHeader {
		f, ok := field[col]
		if !ok {
			t.Errorf("lookup.csv column %q has no field in elastic/verdicts-index.json", col)
			continue
		}
		if !mapped[f] {
			t.Errorf("elastic/verdicts-index.json does not map %q (lookup.csv column %q)", f, col)
		}
	}
	if idx["settings"].(map[string]any)["index.mode"] != "lookup" {
		t.Error("the verdicts index needs index.mode lookup for LOOKUP JOIN")
	}
	for _, col := range []string{"device", "pid", "start", "verdict"} {
		if !strings.Contains(falcon, col) {
			t.Errorf("crowdstrike/llm-egress.txt does not mention lookup.csv column %q", col)
		}
	}
	if !strings.Contains(falcon, "column=[device, pid]") || !strings.Contains(falcon, "agent-tag-lookup.csv") {
		t.Error("the Falcon lookup block must match device and pid of agent-tag-lookup.csv")
	}
}

// mappingFields returns the dotted names of the leaf fields of a mapping.
func mappingFields(t *testing.T, where string, mapping map[string]any) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	var walk func(prefix string, props map[string]any)
	walk = func(prefix string, props map[string]any) {
		for name, v := range props {
			f, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("%s: property %s is not an object", where, prefix+name)
			}
			if sub, ok := f["properties"].(map[string]any); ok {
				walk(prefix+name+".", sub)
				continue
			}
			if _, ok := f["type"]; !ok {
				t.Fatalf("%s: property %s has no type", where, prefix+name)
			}
			out[prefix+name] = true
		}
	}
	props, ok := mapping["properties"].(map[string]any)
	if !ok {
		t.Fatalf("%s: no mapping properties", where)
	}
	walk("", props)
	return out
}

func leaves(prefix string, v any, out map[string]any) {
	if m, ok := v.(map[string]any); ok {
		for k, x := range m {
			leaves(prefix+k+".", x, out)
		}
		return
	}
	out[strings.TrimSuffix(prefix, ".")] = v
}

// run drives the real CLI in process, with its own home.
func run(t *testing.T, args ...string) (string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	app := &cli.App{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb, Version: "test"}
	if code := app.Run(args); code != 0 {
		t.Fatalf("agent-tag %v exited %d: %s", args, code, errb.String())
	}
	return out.String(), errb.String()
}

// The revoked-id content reads what 'agent-tag list --revoked' writes: the
// index, the fields of the documents, the CSV columns, and a regex that fits
// the placeholder the Falcon files ship with.
func TestRevokedContentFollowsListRevoked(t *testing.T) {
	t.Setenv("AGENT_TAG_HOME", t.TempDir())
	t.Setenv("AGENT_TAG_MARKER_DIR", t.TempDir())
	run(t, "keygen")
	_, errs := run(t, "issue", "--owner", "o", "--agent", "a", "--kind", "custom", "--purpose", "rules test", "--ttl", "1h")
	id := regexp.MustCompile(`agt2_[0-9a-f]{32}_[0-9a-f]{16}`).FindString(errs)
	if id == "" {
		t.Fatalf("issue printed no tag id: %s", errs)
	}
	run(t, "revoke", id, "--reason", "rules test")

	// Elastic: the bulk lines, the template and the rule agree.
	bulk, _ := run(t, "list", "--revoked", "--format", "elastic")
	lines := strings.Split(strings.TrimSpace(bulk), "\n")
	if len(lines) != 2 {
		t.Fatalf("want an action line and a document:\n%s", bulk)
	}
	var action struct {
		Index struct {
			Index string `json:"_index"`
		} `json:"index"`
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &action); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(lines[1]), &doc); err != nil {
		t.Fatal(err)
	}
	tmpl := jsonFile(t, "elastic/revoked-index-template.json")
	patterns, _ := tmpl["index_patterns"].([]any)
	if len(patterns) != 1 || patterns[0] != action.Index.Index {
		t.Errorf("template index_patterns %v, the bulk lines write to %q", patterns, action.Index.Index)
	}
	mapped := mappingFields(t, "elastic/revoked-index-template.json", tmpl["template"].(map[string]any)["mappings"].(map[string]any))
	fields := map[string]any{}
	leaves("", doc, fields)
	for f := range fields {
		if !mapped[f] {
			t.Errorf("the documents hold %q, which elastic/revoked-index-template.json does not map", f)
		}
	}
	rule := ndjson(t, "elastic/revoked-tag.ndjson")
	if len(rule) != 1 || rule[0]["type"] != "threat_match" {
		t.Fatalf("elastic/revoked-tag.ndjson must hold one threat_match rule")
	}
	r := rule[0]
	if ti, _ := r["threat_index"].([]any); len(ti) != 1 || ti[0] != action.Index.Index {
		t.Errorf("the rule reads threat_index %v, the bulk lines write to %q", r["threat_index"], action.Index.Index)
	}
	tq := str(t, "revoked-tag.ndjson", r, "threat_query")
	for _, f := range []string{"event.kind", "event.dataset", "threat.indicator.provider"} {
		v, ok := fields[f].(string)
		if !ok || !strings.Contains(tq, f+`:"`+v+`"`) && !strings.Contains(tq, f+":"+v) {
			t.Errorf("threat_query %q does not select documents by %s=%v", tq, f, fields[f])
		}
	}
	got := map[string]string{} // process field -> indicator fields compared with it
	for _, e := range r["threat_mapping"].([]any) {
		for _, en := range e.(map[string]any)["entries"].([]any) {
			m := en.(map[string]any)
			if _, ok := fields[m["value"].(string)]; !ok {
				t.Errorf("threat_mapping compares with %v, which the documents lack", m["value"])
			}
			got[m["value"].(string)] = m["field"].(string)
		}
	}
	if got["agent_tag.tag_id"] != "process.args" || got["agent_tag.tag_arg"] != "process.args" {
		t.Errorf("threat_mapping %v must compare process.args with agent_tag.tag_id and with agent_tag.tag_arg", got)
	}
	if fields["agent_tag.tag_arg"] != "--tag="+id || fields["agent_tag.tag_id"] != id {
		t.Errorf("tag_id %v, tag_arg %v for tag %s", fields["agent_tag.tag_id"], fields["agent_tag.tag_arg"], id)
	}

	// CSV: the lookup file of the Falcon hunting query and Defender externaldata.
	csvOut, _ := run(t, "list", "--revoked", "--format", "csv")
	header, _, _ := strings.Cut(csvOut, "\n")
	if header != "tag_id,kid,revoked_at,reason" {
		t.Errorf("CSV header %q", header)
	}
	hunt := read(t, "crowdstrike/revoked-tag.txt")
	for _, want := range []string{"agent-tag-revoked.csv", "column=tag_id", "include=[kid, revoked_at, reason]"} {
		if !strings.Contains(hunt, want) {
			t.Errorf("crowdstrike/revoked-tag.txt lacks %q, which the CSV needs", want)
		}
	}

	// Falcon: the regex line fits the placeholder shape (Go regexp, whole
	// match), and the placeholders in the shipped files compile and match.
	fal, _ := run(t, "list", "--revoked", "--format", "falcon")
	if !regexp.MustCompile(`^\.\*\(agt2_[0-9a-f]{32}_[0-9a-f]{16}\)\.\*\n$`).MatchString(fal) {
		t.Errorf("one id should give the form .*(id).*, got %q", fal)
	}
	ioa := jsonFile(t, "crowdstrike/revoked-tag-ioa.json")
	var cl string
	for _, fv := range ioa["rule"].(map[string]any)["field_values"].([]any) {
		m := fv.(map[string]any)
		if m["name"] == "CommandLine" {
			cl = m["value"].(string)
		}
	}
	placeholder := "agent-tag run --tag agt2_00000000000000000000000000000000_0000000000000000 -- claude"
	if re, err := regexp.Compile(`^(?:` + cl + `)$`); err != nil || !re.MatchString(placeholder) {
		t.Errorf("the CommandLine placeholder %q must compile and match %q (%v)", cl, placeholder, err)
	}
	fals := strings.TrimSpace(fal)
	if re := regexp.MustCompile(`^(?:` + fals + `)$`); !re.MatchString("agent-tag run --tag=" + id + " -- claude") {
		t.Errorf("the regex of the real list does not match --tag=%s", id)
	}
}

// Every JSON file of the Falcon and Elastic content parses, and the Falcon
// API template has the shape of the calls it is for.
func TestFalconAndElasticJSONParse(t *testing.T) {
	for _, f := range []string{"elastic/revoked-index-template.json", "elastic/verdicts-index.json", "crowdstrike/revoked-tag-ioa.json"} {
		jsonFile(t, f)
	}
	for _, f := range []string{"elastic/revoked-tag.ndjson", "elastic/llm-egress.ndjson"} {
		for _, r := range ndjson(t, f) {
			for _, k := range []string{"rule_id", "name", "description", "type", "risk_score", "severity", "interval", "from"} {
				if _, ok := r[k]; !ok {
					t.Errorf("%s: rule %v lacks %q", f, r["rule_id"], k)
				}
			}
			if !strings.Contains(strings.ToLower(str(t, f, r, "description")), "not tested against a live tenant") {
				t.Errorf("%s: the description of %v must say it is not tested against a live tenant", f, r["rule_id"])
			}
		}
	}
	ioa := jsonFile(t, "crowdstrike/revoked-tag-ioa.json")
	group, rule := ioa["rule_group"].(map[string]any), ioa["rule"].(map[string]any)
	for _, k := range []string{"name", "description", "platform", "comment"} {
		str(t, "rule_group", group, k)
	}
	for _, k := range []string{"name", "description", "comment", "rulegroup_id", "ruletype_id", "pattern_severity"} {
		str(t, "rule", rule, k)
	}
	if rule["disposition_id"] != float64(20) {
		t.Errorf("the template ships with Detect (20), got %v", rule["disposition_id"])
	}
	seen := map[string]bool{}
	for _, fv := range rule["field_values"].([]any) {
		m := fv.(map[string]any)
		seen[m["name"].(string)] = true
		if m["type"] != "excludable" || len(m["values"].([]any)) != 2 {
			t.Errorf("field %v: want type excludable with an include and an exclude value", m["name"])
		}
	}
	for _, n := range []string{"GrandparentImageFilename", "GrandparentCommandLine", "ParentImageFilename", "ParentCommandLine", "ImageFilename", "CommandLine"} {
		if !seen[n] {
			t.Errorf("revoked-tag-ioa.json lacks the Process Creation field %s", n)
		}
	}
}
