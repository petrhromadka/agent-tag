package rulegen

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/framework"
)

// The framework ids of a rule file are a generated block too, written from
// rules/frameworks.json instead of the catalog:
//
//	// GENERATED BEGIN frameworks: ...
//	// MITRE ATLAS v2026.11: AML.T0074 Masquerading
//	// GENERATED END frameworks
//
// KQL and CrowdStrike files get the ids as comment lines, a Sigma rule as
// `tags` (atlas.aml.t0074, owasp.agentic2026.asi03, ...), a Wazuh file as an
// XML comment, an Elastic rule as a `threat` member in the ATLAS framework
// and as tags. A file that has no block yet gets one at a fixed place on the
// first run. The Sysmon configuration has no place for
// them: docs/threat-model.md lists the ids of the Sysmon configuration. The
// osquery pack has a place after all: the description of each query ends with a
// sentence that lists the ids of its entry, "osquery/agent-tag.conf#<query>"
// (see rewriteOsqueryFrameworks).

// frameworksID is the block id of the framework ids of a rule file.
const frameworksID = "frameworks"

// frameworksBegin is the text of the BEGIN line without its comment mark.
const frameworksBegin = "GENERATED BEGIN frameworks: threat framework ids (go run ./cmd/rulegen; edit rules/frameworks.json)"

// frameworkDocBlocks are the block ids of docs/threat-model.md.
var frameworkDocBlocks map[string]func(*framework.Data) []string

// FrameworkDocs are the documentation files that hold generated tables of the
// framework data.
var FrameworkDocs = []string{"docs/threat-model.md"}

// frameworkFiles returns the rule files that carry a frameworks block, as
// paths relative to the repository root, in the order of the data file's rule
// keys. The osquery pack (JSON without comments) and an Elastic file are
// handled by their own writers.
func frameworkFiles(fw *framework.Data) []string {
	seen := map[string]bool{}
	var out []string
	for _, k := range fw.RuleKeys() {
		file, _, _ := strings.Cut(k, "#")
		if seen[file] || strings.HasSuffix(file, ".conf") {
			continue
		}
		seen[file] = true
		out = append(out, "rules/"+file)
	}
	return out
}

// renderFrameworks returns text with the frameworks block of the rule file rel
// (below rules/) written from fw, inserting the block first when the file has
// none. An Elastic file is rewritten member by member instead.
func renderFrameworks(rel, text string, fw *framework.Data) (string, error) {
	file := strings.TrimPrefix(rel, "rules/")
	if strings.HasSuffix(file, ".ndjson") {
		return rewriteElasticFrameworks(file, text, fw)
	}
	entry, ok := fw.Rule(file)
	if !ok {
		return text, nil
	}
	style := styleOf(file)
	if !strings.Contains(text, "GENERATED BEGIN "+frameworksID) {
		var err error
		if text, err = insertFrameworksBlock(text, style); err != nil {
			return "", err
		}
	}
	body := frameworkLines(fw, entry, style)
	out, _, err := render(text, nil, map[string]func() []string{frameworksID: func() []string { return body }}, false)
	return out, err
}

type fileStyle int

const (
	styleSlashes fileStyle = iota // // comment lines: KQL, CrowdStrike queries
	styleHash                     // # comment lines: the CrowdStrike IOA text
	styleSigma                    // a tags list
	styleXML                      // an XML comment
)

func styleOf(file string) fileStyle {
	switch {
	case strings.HasSuffix(file, ".yml"):
		return styleSigma
	case strings.HasSuffix(file, ".xml"):
		return styleXML
	case file == "crowdstrike/revoked-tag-ioa.txt":
		return styleHash
	}
	return styleSlashes
}

// insertFrameworksBlock adds an empty frameworks block at the place of its
// style: a Sigma rule before logsource, a comment style after the leading
// comment lines, an XML file after the first comment.
func insertFrameworksBlock(text string, style fileStyle) (string, error) {
	lines := strings.Split(text, "\n")
	at := -1
	var block []string
	switch style {
	case styleSigma:
		for i, l := range lines {
			if strings.HasPrefix(l, "logsource:") {
				at = i
				break
			}
		}
		block = []string{"tags:", "    # " + frameworksBegin, "    # GENERATED END " + frameworksID}
	case styleXML:
		for i, l := range lines {
			if strings.Contains(l, "-->") {
				at = i + 1
				break
			}
		}
		block = []string{"<!-- " + frameworksBegin, "GENERATED END " + frameworksID + " -->"}
	case styleHash:
		for i, l := range lines {
			if strings.TrimSpace(l) == "" {
				at = i + 1
				break
			}
		}
		block = []string{"# " + frameworksBegin, "# GENERATED END " + frameworksID, ""}
	default:
		at = 0
		for at < len(lines) && strings.HasPrefix(lines[at], "//") {
			at++
		}
		block = []string{"//", "// " + frameworksBegin, "// GENERATED END " + frameworksID}
		// A Continuous (NRT) rule is pasted from the marker line down, and nothing
		// below it may be a comment: the block goes above it, after its "//" line.
		for i := 0; i < at; i++ {
			if strings.HasPrefix(lines[i], "// QUERY STARTS HERE") {
				at = i
				block = []string{"// " + frameworksBegin, "// GENERATED END " + frameworksID, "//"}
				break
			}
		}
	}
	if at < 0 {
		return "", errors.New("no place for the frameworks block")
	}
	out := append(append(append([]string{}, lines[:at]...), block...), lines[at:]...)
	return strings.Join(out, "\n"), nil
}

// frameworkLines returns the lines between BEGIN and END of a frameworks
// block, without indentation.
func frameworkLines(fw *framework.Data, e framework.Entry, style fileStyle) []string {
	r := e.Refs
	if style == styleSigma {
		var out []string
		for _, id := range r.ATLAS {
			out = append(out, "- "+SigmaTag(id))
		}
		for _, id := range r.Mitigations {
			out = append(out, "- "+SigmaTag(id))
		}
		for _, id := range r.Agentic {
			out = append(out, "- "+SigmaTag(id))
		}
		for _, id := range r.LLM {
			out = append(out, "- "+SigmaTag(id))
		}
		for _, id := range r.NHI {
			out = append(out, "- "+SigmaTag(id))
		}
		return out
	}
	prefix := "// "
	switch style {
	case styleHash:
		prefix = "# "
	case styleXML:
		prefix = "  "
	}
	atlas := fw.Sources["atlas"].Release
	var lines []string
	add := func(label string, ids []string) {
		if len(ids) == 0 {
			return
		}
		labels := make([]string, len(ids))
		for i, id := range ids {
			labels[i] = fw.Label(id)
		}
		lines = append(lines, wrapLabelled(label, labels, 100-len(prefix))...)
	}
	add("MITRE ATLAS "+atlas+" techniques", r.ATLAS)
	add("MITRE ATLAS "+atlas+" mitigations", r.Mitigations)
	add("OWASP Agentic Top 10 2026", r.Agentic)
	add("OWASP LLM Top 10 2025", r.LLM)
	add("OWASP NHI Top 10 2025", r.NHI)
	lines = append(lines, wrapText("Why: "+e.Why, 100-len(prefix))...)
	lines = append(lines, "Mapping: rules/frameworks.json; what is and is not covered: docs/threat-model.md")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return lines
}

// wrapText breaks text into lines of at most width columns at spaces;
// continuation lines are indented by two spaces.
func wrapText(text string, width int) []string {
	var lines []string
	cur := ""
	for _, w := range strings.Fields(text) {
		switch {
		case cur == "":
			cur = w
		case len(cur)+1+len(w) > width:
			lines = append(lines, cur)
			cur = "  " + w
		default:
			cur += " " + w
		}
	}
	return append(lines, cur)
}

// wrapLabelled writes "<label>: a; b; c" over as many lines of at most width
// columns as it takes; continuation lines are indented by two spaces.
func wrapLabelled(label string, items []string, width int) []string {
	var lines []string
	cur := label + ":"
	for i, it := range items {
		sep := ";"
		if i == len(items)-1 {
			sep = ""
		}
		piece := " " + it + sep
		if len(cur)+len(piece) > width && cur != label+":" {
			lines = append(lines, cur)
			cur = "  " + strings.TrimPrefix(piece, " ")
			continue
		}
		cur += piece
	}
	return append(lines, cur)
}

// SigmaTag returns the Sigma tag of a framework id: lower case, namespace
// first, no colon (Sigma tags allow [a-z0-9._-]). AML.T0074 is atlas.aml.t0074,
// ASI03 is owasp.agentic2026.asi03, LLM06:2025 is owasp.llm2025.llm06 and
// NHI5:2025 is owasp.nhi2025.nhi5.
func SigmaTag(id string) string {
	low := strings.ToLower(id)
	switch {
	case strings.HasPrefix(id, "AML."):
		return "atlas." + low
	case strings.HasPrefix(id, "ASI"):
		return "owasp.agentic2026." + low
	case strings.HasPrefix(id, "LLM"):
		n, year, _ := strings.Cut(low, ":")
		return "owasp.llm" + year + "." + n
	case strings.HasPrefix(id, "NHI"):
		n, year, _ := strings.Cut(low, ":")
		return "owasp.nhi" + year + "." + n
	}
	return low
}

// kv is one member of a JSON object, with its value as written.
type kv struct {
	key string
	val json.RawMessage
}

// readObject splits one JSON object into its members in file order.
func readObject(line string) ([]kv, error) {
	dec := json.NewDecoder(strings.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not an object")
	}
	var out []kv
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, kv{kt.(string), v})
	}
	return out, nil
}

// writeObject writes members as a one-line JSON object, strings unescaped
// the way the files of rules/ are written.
func writeObject(members []kv) string {
	var b bytes.Buffer
	b.WriteByte('{')
	for i, m := range members {
		if i > 0 {
			b.WriteByte(',')
		}
		k, _ := json.Marshal(m.key)
		b.Write(k)
		b.WriteByte(':')
		b.Write(m.val)
	}
	b.WriteByte('}')
	return b.String()
}

func marshalNoEscape(v any) json.RawMessage {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return json.RawMessage(bytes.TrimSpace(b.Bytes()))
}

type elasticRef struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Reference string `json:"reference"`
}

type elasticThreat struct {
	Framework string       `json:"framework"`
	Tactic    elasticRef   `json:"tactic"`
	Technique []elasticRef `json:"technique,omitempty"`
}

// elasticThreats returns the `threat` member of an Elastic rule for ATLAS
// techniques: one entry per tactic, the techniques that achieve it below it.
func elasticThreats(fw *framework.Data, techniques []string) []elasticThreat {
	byTactic := map[string][]string{}
	var tactics []string
	for _, id := range techniques {
		for _, ta := range fw.Items.ATLAS.Techniques[id].Tactics {
			if _, ok := byTactic[ta]; !ok {
				tactics = append(tactics, ta)
			}
			byTactic[ta] = append(byTactic[ta], id)
		}
	}
	tactics = framework.Union(framework.Refs{ATLAS: tactics}).ATLAS
	out := make([]elasticThreat, 0, len(tactics))
	for _, ta := range tactics {
		t := elasticThreat{
			Framework: "MITRE ATLAS",
			Tactic:    elasticRef{ID: ta, Name: fw.Items.ATLAS.Tactics[ta], Reference: framework.URL(ta)},
		}
		for _, id := range byTactic[ta] {
			t.Technique = append(t.Technique, elasticRef{ID: id, Name: fw.Items.ATLAS.Techniques[id].Name, Reference: framework.URL(id)})
		}
		out = append(out, t)
	}
	return out
}

// frameworkTagPrefixes are the prefixes of the tags the generator owns.
var frameworkTagPrefixes = []string{"MITRE ATLAS Mitigation: ", "OWASP Agentic: ", "OWASP LLM: ", "OWASP NHI: "}

// rewriteElasticFrameworks sets `threat` and the framework tags of every rule
// of an Elastic ndjson file from the data. Rules the data does not know are
// an error: the test of rules/ wants an entry for each.
func rewriteElasticFrameworks(file, text string, fw *framework.Data) (string, error) {
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		members, err := readObject(line)
		if err != nil {
			return "", fmt.Errorf("line %d: %w", i+1, err)
		}
		var ruleID string
		tagsAt := -1
		for j, m := range members {
			switch m.key {
			case "rule_id":
				_ = json.Unmarshal(m.val, &ruleID)
			case "tags":
				tagsAt = j
			}
		}
		entry, ok := fw.Rule(file + "#" + ruleID)
		if !ok {
			return "", fmt.Errorf("line %d: rule %q has no entry %q in rules/frameworks.json", i+1, ruleID, file+"#"+ruleID)
		}
		r := entry.Refs

		var tags []string
		if tagsAt >= 0 {
			if err := json.Unmarshal(members[tagsAt].val, &tags); err != nil {
				return "", fmt.Errorf("line %d: tags: %w", i+1, err)
			}
		}
		kept := tags[:0:0]
		for _, tg := range tags {
			own := false
			for _, p := range frameworkTagPrefixes {
				own = own || strings.HasPrefix(tg, p)
			}
			if !own {
				kept = append(kept, tg)
			}
		}
		for _, id := range r.Mitigations {
			kept = append(kept, "MITRE ATLAS Mitigation: "+id)
		}
		for _, id := range r.Agentic {
			kept = append(kept, "OWASP Agentic: "+id)
		}
		for _, id := range r.LLM {
			kept = append(kept, "OWASP LLM: "+id)
		}
		for _, id := range r.NHI {
			kept = append(kept, "OWASP NHI: "+id)
		}

		var out []kv
		threat := kv{"threat", marshalNoEscape(elasticThreats(fw, r.ATLAS))}
		if len(r.ATLAS) == 0 {
			threat = kv{}
		}
		placed := false
		for _, m := range members {
			switch m.key {
			case "threat":
				continue
			case "tags":
				if threat.key != "" && !placed {
					out = append(out, threat)
					placed = true
				}
				out = append(out, kv{"tags", marshalNoEscape(kept)})
				continue
			}
			out = append(out, m)
		}
		if tagsAt < 0 {
			out = append(out, kv{"tags", marshalNoEscape(kept)})
		}
		if threat.key != "" && !placed {
			out = append(out, threat)
		}
		lines[i] = writeObject(out)
	}
	return strings.Join(lines, "\n"), nil
}

// osqueryFrameworksMark starts the generated sentence at the end of the
// description of an osquery query.
const osqueryFrameworksMark = " Framework ids: "

// osqueryQuery matches a query of the osquery pack up to the end of its
// description string: the query name, then the description with its text.
var osqueryQuery = regexp.MustCompile(`(?s)("(agent_tag_[a-z_]+)": \{.*?"description": ")((?:[^"\\]|\\.)*)(")`)

// rewriteOsqueryFrameworks writes the framework ids of every query of the osquery
// pack at the end of its description, from the entry "osquery/agent-tag.conf#<query>":
// "... Framework ids: AML.T0103 AML.M0024 ASI10." A sentence from an earlier run is
// replaced, so the result does not depend on how often it runs. A query without an
// entry is an error: every query of the pack carries at least one id.
func rewriteOsqueryFrameworks(text string, fw *framework.Data) (string, error) {
	var firstErr error
	n := 0
	out := osqueryQuery.ReplaceAllStringFunc(text, func(m string) string {
		p := osqueryQuery.FindStringSubmatch(m)
		name, desc := p[2], p[3]
		n++
		entry, ok := fw.Rule("osquery/agent-tag.conf#" + name)
		if !ok || entry.IsZero() {
			if firstErr == nil {
				firstErr = fmt.Errorf("osquery query %q has no entry %q with ids in rules/frameworks.json", name, "osquery/agent-tag.conf#"+name)
			}
			return m
		}
		if i := strings.Index(desc, osqueryFrameworksMark); i >= 0 {
			desc = desc[:i]
		}
		return p[1] + desc + osqueryFrameworksMark + strings.Join(entry.IDs(), " ") + "." + p[4]
	})
	if firstErr != nil {
		return "", firstErr
	}
	if n == 0 {
		return "", errors.New("the osquery pack has no query to write framework ids to")
	}
	return out, nil
}
