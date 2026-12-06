package rulegen

import (
	"fmt"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/framework"
)

func init() {
	frameworkDocBlocks = map[string]func(*framework.Data) []string{
		"md-fw-agentic": func(d *framework.Data) []string { return mdCoverage(d, "owasp_agentic") },
		"md-fw-llm":     func(d *framework.Data) []string { return mdCoverage(d, "owasp_llm") },
		"md-fw-nhi":     func(d *framework.Data) []string { return mdCoverage(d, "owasp_nhi") },
		"md-fw-codes":   mdCodes,
		"md-fw-rules":   mdRules,
		"md-fw-atlas":   mdATLAS,
	}
}

// mdCell makes text safe for a table cell.
func mdCell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "\n", " ")
}

// listOf returns the items of one OWASP list and the function that picks its
// ids out of a mapping.
func listOf(fw *framework.Data, list string) (map[string]string, func(framework.Refs) []string) {
	switch list {
	case "owasp_agentic":
		return fw.Items.Agentic, func(r framework.Refs) []string { return r.Agentic }
	case "owasp_llm":
		return fw.Items.LLM, func(r framework.Refs) []string { return r.LLM }
	}
	return fw.Items.NHI, func(r framework.Refs) []string { return r.NHI }
}

// mdCoverage is the coverage table of one OWASP list: per item the level, what
// agent-tag does and does not do, and the codes and rules that carry the id.
func mdCoverage(fw *framework.Data, list string) []string {
	items, pick := listOf(fw, list)
	ids := make([]string, 0, len(items))
	for id := range items {
		ids = append(ids, id)
	}
	ids = framework.Union(framework.Refs{Agentic: ids}).Agentic // sorts numerically

	type code struct{ kind, name string }
	codesOf := map[string][]code{}
	collect := func(kind string, m map[string]framework.Entry) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			for _, id := range pick(m[k].Refs) {
				codesOf[id] = append(codesOf[id], code{kind, k})
			}
		}
	}
	collect("verdict", fw.Verdicts)
	collect("reason", fw.Reasons)
	collect("finding", fw.Findings)
	rulesOf := map[string]int{}
	for _, e := range fw.Rules {
		for _, id := range pick(e.Refs) {
			rulesOf[id]++
		}
	}

	out := []string{"| Item | Coverage | What agent-tag does and does not do | Carried by |", "| --- | --- | --- | --- |"}
	for _, id := range ids {
		c := fw.Coverage[list][id]
		var by []string
		const show = 5
		for i, cd := range codesOf[id] {
			if i == show {
				by = append(by, fmt.Sprintf("%d more codes", len(codesOf[id])-show))
				break
			}
			by = append(by, "`"+cd.name+"`")
		}
		if n := rulesOf[id]; n > 0 {
			by = append(by, fmt.Sprintf("%d rules", n))
		}
		carried := "nothing"
		if len(by) > 0 {
			carried = strings.Join(by, ", ")
		}
		out = append(out, fmt.Sprintf("| **%s** %s | %s | %s | %s |", id, items[id], c.Level, mdCell(c.Note), mdCell(carried)))
	}
	return out
}

func idCell(ids []string) string { return strings.Join(ids, " ") }

// mdCodes is the table of every verdict, reason and finding with its ids.
func mdCodes(fw *framework.Data) []string {
	out := []string{"| Code | Kind | Why | ATLAS | ATLAS mitigations | Agentic | LLM | NHI |", "| --- | --- | --- | --- | --- | --- | --- | --- |"}
	add := func(kind string, m map[string]framework.Entry) {
		names := make([]string, 0, len(m))
		for k := range m {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			e := m[k]
			out = append(out, fmt.Sprintf("| `%s` | %s | %s | %s | %s | %s | %s | %s |", k, kind, mdCell(e.Why),
				idCell(e.ATLAS), idCell(e.Mitigations), idCell(e.Agentic), idCell(e.LLM), idCell(e.NHI)))
		}
	}
	add("verdict", fw.Verdicts)
	add("reason", fw.Reasons)
	add("finding", fw.Findings)
	names := make([]string, 0, len(fw.Unmapped))
	for k := range fw.Unmapped {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		out = append(out, fmt.Sprintf("| `%s` | none | %s | | | | | |", k, mdCell(fw.Unmapped[k])))
	}
	return out
}

// mdRules is the table of every rule file with its ids.
func mdRules(fw *framework.Data) []string {
	out := []string{"| Rule | ATLAS | ATLAS mitigations | Agentic | LLM | NHI |", "| --- | --- | --- | --- | --- | --- |"}
	for _, k := range fw.RuleKeys() {
		e := fw.Rules[k]
		out = append(out, fmt.Sprintf("| `%s` | %s | %s | %s | %s | %s |", k,
			idCell(e.ATLAS), idCell(e.Mitigations), idCell(e.Agentic), idCell(e.LLM), idCell(e.NHI)))
	}
	return out
}

// mdATLAS lists the ATLAS techniques and mitigations the mapping uses.
func mdATLAS(fw *framework.Data) []string {
	var techniques, mitigations []string
	for id := range fw.Items.ATLAS.Techniques {
		techniques = append(techniques, id)
	}
	for id := range fw.Items.ATLAS.Mitigations {
		mitigations = append(mitigations, id)
	}
	techniques = framework.Union(framework.Refs{ATLAS: techniques}).ATLAS
	mitigations = framework.Union(framework.Refs{ATLAS: mitigations}).ATLAS

	count := func(id string, pick func(framework.Refs) []string) int {
		n := 0
		for _, m := range []map[string]framework.Entry{fw.Verdicts, fw.Reasons, fw.Findings, fw.Rules} {
			for _, e := range m {
				for _, got := range pick(e.Refs) {
					if got == id {
						n++
					}
				}
			}
		}
		return n
	}
	out := []string{"| Technique | Name | Tactics | Entries |", "| --- | --- | --- | --- |"}
	for _, id := range techniques {
		t := fw.Items.ATLAS.Techniques[id]
		var tac []string
		for _, ta := range t.Tactics {
			tac = append(tac, fw.Items.ATLAS.Tactics[ta])
		}
		out = append(out, fmt.Sprintf("| [%s](%s) | %s | %s | %d |", id, framework.URL(id), t.Name, strings.Join(tac, ", "), count(id, func(r framework.Refs) []string { return r.ATLAS })))
	}
	out = append(out, "", "| Mitigation | Name | Entries |", "| --- | --- | --- |")
	for _, id := range mitigations {
		out = append(out, fmt.Sprintf("| [%s](%s) | %s | %d |", id, framework.URL(id), fw.Items.ATLAS.Mitigations[id], count(id, func(r framework.Refs) []string { return r.Mitigations })))
	}
	return out
}
