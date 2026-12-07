package rulegen

// The permission-bypass rules (Sigma, KQL, Elastic EQL, osquery) are written
// from the unsafe_modes of the catalog: for each agent the flags that skip or
// lower its permission prompts, found on the command line of the agent's own
// process (by its image name, or its package name under an interpreter).
//
// A rule cannot tell a sanctioned launch from another one: the Sigma, EQL and
// osquery rules leave out the agents that an agent-tag launcher starts with a
// tag claim, and the KQL and ES|QL variants that read reconcile's verdict
// lookup leave out every process whose verdict is verified, which is only the
// case when the tag's modes binding allows the mode.

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
)

// unsafeAgent is what the rules need to know about one agent that has unsafe
// modes.
type unsafeAgent struct {
	kind    string
	name    string
	images  []string // process names, as the catalog writes them
	markers []string // package names under an interpreter
	// by mode: the flag patterns of each
	bypass, auto []catalog.Pattern
}

func (a unsafeAgent) ident() string { return strings.ReplaceAll(a.kind, "-", "_") }

func (a unsafeAgent) patterns(mode string) []catalog.Pattern {
	if mode == catalog.ModeBypass {
		return a.bypass
	}
	return a.auto
}

// unsafeAgents returns the agents with unsafe modes that a process rule can
// recognize (they have a process name or a package marker), in catalog order.
func unsafeAgents(c *catalog.Catalog) []unsafeAgent {
	var out []unsafeAgent
	for _, ag := range c.UnsafeAgents() {
		if len(ag.ProcessNames) == 0 && len(ag.CmdlineMarkers) == 0 {
			continue
		}
		u := unsafeAgent{kind: ag.Kind, name: ag.Name, images: ag.ProcessNames, markers: ag.CmdlineMarkers}
		for _, m := range ag.UnsafeModes {
			if m.Mode == catalog.ModeBypass {
				u.bypass = appendPatterns(u.bypass, m.Patterns())
			} else {
				u.auto = appendPatterns(u.auto, m.Patterns())
			}
		}
		out = append(out, u)
	}
	return out
}

func appendPatterns(dst, add []catalog.Pattern) []catalog.Pattern {
	for _, p := range add {
		dup := false
		for _, have := range dst {
			if have == p {
				dup = true
			}
		}
		if !dup {
			dst = append(dst, p)
		}
	}
	return dst
}

// allPatterns is both modes' patterns, bypass first.
func (a unsafeAgent) allPatterns() []catalog.Pattern {
	return append(append([]catalog.Pattern{}, a.bypass...), a.auto...)
}

func split(ps []catalog.Pattern) (long, word []string) {
	for _, p := range ps {
		if p.Word {
			word = append(word, p.Text)
		} else {
			long = append(long, p.Text)
		}
	}
	return long, word
}

// ---- Sigma

// sigmaUnsafe writes the selections and the condition of the permission
// bypass rule for one family of operating systems. windows says which image
// names count (the .exe ones, with a backslash in front) and which marker
// spellings (with Windows separators too).
func sigmaUnsafe(c *catalog.Catalog, windows bool) []string {
	var lines []string
	var terms []string
	interps := interpreterImages(c, windows)
	for _, a := range unsafeAgents(c) {
		var images []string
		for _, n := range a.images {
			if strings.HasSuffix(strings.ToLower(n), ".exe") == windows {
				if windows {
					images = append(images, `\`+n)
				} else {
					images = append(images, "/"+n)
				}
			}
		}
		var markers []string
		for _, m := range a.markers {
			markers = append(markers, m)
			if windows && strings.Contains(m, "/") {
				markers = append(markers, strings.ReplaceAll(m, "/", `\`))
			}
		}
		if len(images) == 0 && len(markers) == 0 {
			continue
		}
		id := a.ident()
		long, word := split(a.allPatterns())
		lines = append(lines, "# "+a.name+": "+strings.Join(flagNames(a), ", "))
		lines = append(lines, "flags_"+id+":")
		if len(word) == 0 {
			lines = append(lines, "    CommandLine|contains:")
			lines = append(lines, prefixAll(sigmaList(long), "        ")...)
		} else {
			lines = append(lines, "    - CommandLine|contains:")
			lines = append(lines, prefixAll(sigmaList(append(append([]string{}, long...), padded(word)...)), "          ")...)
			lines = append(lines, "    - CommandLine|endswith:")
			lines = append(lines, prefixAll(sigmaList(trailing(word)), "          ")...)
		}
		var which []string
		if len(images) > 0 {
			lines = append(lines, "image_"+id+":", "    Image|endswith:")
			lines = append(lines, prefixAll(sigmaList(images), "        ")...)
			which = append(which, "image_"+id)
		}
		if len(markers) > 0 && len(interps) > 0 {
			lines = append(lines, "package_"+id+":", "    Image|endswith:")
			lines = append(lines, prefixAll(sigmaList(interps), "        ")...)
			lines = append(lines, "    CommandLine|contains:")
			lines = append(lines, prefixAll(sigmaList(markers), "        ")...)
			which = append(which, "package_"+id)
		}
		if len(which) == 0 {
			// Nothing to recognize the agent by on this operating system:
			// drop the flags selection again.
			lines = dropLast(lines, "# "+a.name+":")
			continue
		}
		who := which[0]
		if len(which) > 1 {
			who = "(" + strings.Join(which, " or ") + ")"
		}
		terms = append(terms, "flags_"+id+" and "+who)
	}
	lines = append(lines, "condition: >-", "    (")
	for i, t := range terms {
		sep := "    "
		if i > 0 {
			sep = "    or "
		}
		lines = append(lines, sep+"("+t+")")
	}
	lines = append(lines, "    ) and not 1 of filter_*")
	return lines
}

// dropLast removes the lines from the last one that starts with prefix.
func dropLast(lines []string, prefix string) []string {
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(lines[i], prefix) {
			return lines[:i]
		}
	}
	return lines
}

func padded(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = " " + w + " "
	}
	return out
}

func trailing(words []string) []string {
	out := make([]string, len(words))
	for i, w := range words {
		out[i] = " " + w
	}
	return out
}

func flagNames(a unsafeAgent) []string {
	var out []string
	for _, p := range a.allPatterns() {
		if strings.ContainsAny(p.Text, `="'`) {
			continue // the same flag as its spelling with a space, without quotes
		}
		out = append(out, strings.TrimSpace(p.Text))
	}
	return out
}

func interpreterImages(c *catalog.Catalog, windows bool) []string {
	var out []string
	for _, n := range c.Interpreters {
		if strings.HasSuffix(strings.ToLower(n), ".exe") == windows {
			if windows {
				out = append(out, `\`+n)
			} else {
				out = append(out, "/"+n)
			}
		}
	}
	return out
}

// ---- KQL

func kqlStr(items []string) string { return strings.Join(quoteAll(items), ", ") }

// kqlAgentCond is the condition that a process is the agent: its image name,
// or an interpreter that runs its package.
func kqlAgentCond(a unsafeAgent) string {
	var conds []string
	if len(a.images) > 0 {
		conds = append(conds, "FileName in~ ("+kqlStr(a.images)+")")
	}
	if len(a.markers) > 0 {
		conds = append(conds, "(FileName in~ (Interpreters) and CmdNorm has_any ("+kqlStr(a.markers)+"))")
	}
	return "(" + strings.Join(conds, " or ") + ")"
}

// kqlFlagCond is the condition that a command line has one of the flags.
func kqlFlagCond(ps []catalog.Pattern) string {
	var conds []string
	long, word := split(ps)
	for _, l := range long {
		conds = append(conds, "ProcessCommandLine contains "+quote(l))
	}
	if len(word) > 0 {
		var alts []string
		for _, w := range word {
			alts = append(alts, regexp.QuoteMeta(w))
		}
		re := `(^|\s)(` + strings.Join(alts, "|") + `)(\s|$)`
		conds = append(conds, "ProcessCommandLine matches regex @\""+strings.ReplaceAll(re, `"`, `""`)+"\"")
	}
	return strings.Join(conds, "\n        or ")
}

// kqlUnsafe writes the extend that decides whether a process runs in a mode:
// one condition per agent, joined with or.
func kqlUnsafe(c *catalog.Catalog, mode, column string) []string {
	var arms []string
	for _, a := range unsafeAgents(c) {
		ps := a.patterns(mode)
		if len(ps) == 0 {
			continue
		}
		arms = append(arms, "// "+a.name, "("+kqlAgentCond(a)+"\n        and ("+kqlFlagCond(ps)+"))")
	}
	if len(arms) == 0 {
		return []string{"| extend " + column + " = false"}
	}
	out := []string{"| extend " + column + " ="}
	first := true
	for i := 0; i < len(arms); i += 2 {
		line := "    " + arms[i+1]
		if !first {
			line = "    or " + arms[i+1]
		}
		out = append(out, "    "+arms[i], line)
		first = false
	}
	return out
}

// ---- Elastic EQL and ES|QL

// eqlUnsafe writes the condition of the EQL rule: for each agent its image or
// its package under an interpreter, and the flags on the command line.
func eqlUnsafe(c *catalog.Catalog) []string {
	var arms []string
	for _, a := range unsafeAgents(c) {
		var who []string
		if len(a.images) > 0 {
			who = append(who, "process.name : ("+strings.Join(quoteAll(a.images), ", ")+")")
		}
		if len(a.markers) > 0 {
			var likes []string
			for _, m := range a.markers {
				likes = append(likes, quote("*"+m+"*"))
			}
			who = append(who, "(process.name : ("+strings.Join(quoteAll(c.Interpreters), ", ")+") and process.command_line like~ ("+strings.Join(likes, ", ")+"))")
		}
		long, word := split(a.allPatterns())
		var likes []string
		for _, l := range long {
			likes = append(likes, quote("*"+l+"*"))
		}
		for _, w := range word {
			likes = append(likes, quote("* "+w+" *"), quote("* "+w))
		}
		arms = append(arms, "(("+strings.Join(who, " or ")+") and process.command_line like~ ("+strings.Join(likes, ", ")+"))")
	}
	return arms
}

// eqlQuery is the whole EQL query of the plain rule.
func eqlQuery(c *catalog.Catalog) string {
	var b strings.Builder
	b.WriteString("process where event.type == \"start\" and event.action in (\"exec\", \"start\")\n")
	b.WriteString("  and (\n")
	for i, arm := range eqlUnsafe(c) {
		if i > 0 {
			b.WriteString("\n    or ")
		} else {
			b.WriteString("    ")
		}
		b.WriteString(arm)
	}
	b.WriteString("\n  )\n")
	b.WriteString("  /* started by agent-tag with a tag claim: the verified launches are in the verdicts variant */\n")
	b.WriteString("  and not (process.parent.name : (\"agent-tag\", \"agent-tag.exe\") and process.parent.command_line regex~ \".* (run|wrap) (.* )?-{1,2}tag[ =].*\")")
	return b.String()
}

// esqlQuery is the ES|QL query of the verdicts variant: the same agents and
// flags, joined to the reconcile lookup index so that a process with a
// verified verdict is dropped.
func esqlQuery(c *catalog.Catalog) string {
	var arms []string
	for _, a := range unsafeAgents(c) {
		var who []string
		if len(a.images) > 0 {
			who = append(who, "proc_name IN ("+strings.Join(quoteAll(lower(a.images)), ", ")+")")
		}
		if len(a.markers) > 0 {
			var likes []string
			for _, m := range a.markers {
				likes = append(likes, "cmd LIKE "+quote("*"+strings.ToLower(m)+"*"))
			}
			who = append(who, "(proc_name IN ("+strings.Join(quoteAll(lower(c.Interpreters)), ", ")+") AND ("+strings.Join(likes, " OR ")+"))")
		}
		long, word := split(a.allPatterns())
		var flags []string
		for _, l := range long {
			flags = append(flags, "cmd LIKE "+quote("*"+strings.ToLower(l)+"*"))
		}
		for _, w := range word {
			flags = append(flags, "cmd LIKE "+quote("* "+w+" *"), "cmd LIKE "+quote("* "+w))
		}
		arms = append(arms, "(("+strings.Join(who, " OR ")+") AND ("+strings.Join(flags, " OR ")+"))")
	}
	var b strings.Builder
	b.WriteString("FROM logs-endpoint.events.process-*\n")
	b.WriteString("| WHERE event.category == \"process\" AND event.type == \"start\" AND process.name IS NOT NULL AND process.command_line IS NOT NULL\n")
	b.WriteString("| EVAL proc_name = TO_LOWER(process.name), cmd = TO_LOWER(process.command_line)\n")
	b.WriteString("| WHERE " + strings.Join(arms, "\n    OR ") + "\n")
	b.WriteString("| LOOKUP JOIN agent-tag-verdicts ON host.name, process.pid\n")
	b.WriteString("| WHERE verdict IS NULL OR verdict != \"verified\"\n")
	b.WriteString("| STATS starts = COUNT(*), first_seen = MIN(@timestamp), last_seen = MAX(@timestamp) BY host.name, user.name, process.name, process.executable, process.pid, process.command_line, verdict, verdict_reason, tag_id")
	return b.String()
}

func lower(items []string) []string {
	out := make([]string, len(items))
	for i, s := range items {
		out[i] = strings.ToLower(s)
	}
	return out
}

// jsonString writes s as the inside of a JSON string.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return strings.NewReplacer(`<`, "<", `>`, ">", `&`, "&").Replace(string(b[1 : len(b)-1]))
}

// elasticUnsafe matches the query of an Elastic rule between the markers
// "/* GENERATED BEGIN unsafe */" and "/* GENERATED END unsafe */", inside the
// JSON string of the query.
var elasticUnsafe = regexp.MustCompile(`(?s)/\* GENERATED BEGIN unsafe \*/.*?/\* GENERATED END unsafe \*/`)

// rewriteElasticUnsafe rewrites the generated part of the permission bypass
// rules in the NDJSON file: the query of the EQL rule (rule id
// agent-tag-unsafe-permission-bypass) and of the ES|QL rule (rule id
// agent-tag-unsafe-permission-bypass-verdicts).
func rewriteElasticUnsafe(text string, c *catalog.Catalog) (string, error) {
	lines := strings.Split(text, "\n")
	found := 0
	for i, line := range lines {
		if !strings.Contains(line, `"rule_id"`) {
			continue
		}
		var rule struct {
			ID    string `json:"rule_id"`
			Query string `json:"query"`
		}
		if err := json.Unmarshal([]byte(line), &rule); err != nil {
			return "", fmt.Errorf("line %d: %w", i+1, err)
		}
		var body string
		switch rule.ID {
		case "agent-tag-unsafe-permission-bypass":
			body = eqlQuery(c)
		case "agent-tag-unsafe-permission-bypass-verdicts":
			body = esqlQuery(c)
		default:
			continue
		}
		// the query is a JSON string: replace the text between the markers
		// in the line itself, where it is escaped
		repl := `/* GENERATED BEGIN unsafe */\n` + jsonString(body) + `\n/* GENERATED END unsafe */`
		if !elasticUnsafe.MatchString(line) {
			return "", fmt.Errorf("rule %s: no GENERATED BEGIN unsafe marker in its query", rule.ID)
		}
		lines[i] = elasticUnsafe.ReplaceAllLiteralString(line, repl)
		found++
	}
	if found != 2 {
		return "", errors.New("want the two permission bypass rules in the file")
	}
	return strings.Join(lines, "\n"), nil
}

// ---- osquery

// osqueryUnsafe matches the WHERE clause of the agent_tag_unsafe_mode query
// between its markers, which are SQL comments.
var osqueryUnsafe = regexp.MustCompile(`/\* GENERATED BEGIN unsafe \*/.*?/\* GENERATED END unsafe \*/`)

// sqlQuote returns s as the inside of a single-quoted SQL string: lower case, a quote doubled.
func sqlQuote(s string) string {
	return strings.ReplaceAll(strings.ToLower(s), "'", "''")
}

// rewriteOsqueryUnsafe rewrites the agent and flag conditions of the
// agent_tag_unsafe_mode query of the osquery pack.
func rewriteOsqueryUnsafe(text string, c *catalog.Catalog) (string, error) {
	q := func(items []string) string {
		s := make([]string, len(items))
		for i, it := range items {
			s[i] = "'" + it + "'"
		}
		return strings.Join(s, ", ")
	}
	var arms []string
	for _, a := range unsafeAgents(c) {
		var who []string
		if len(a.images) > 0 {
			who = append(who, "p.name IN ("+q(a.images)+")")
		}
		if len(a.markers) > 0 {
			var likes []string
			for _, m := range a.markers {
				likes = append(likes, "p.cmdline LIKE '%"+strings.ReplaceAll(m, "/", "_")+"%'")
			}
			who = append(who, "(p.name IN ("+q(c.Interpreters)+") AND ("+strings.Join(likes, " OR ")+"))")
		}
		long, word := split(a.allPatterns())
		var flags []string
		for _, l := range long {
			flags = append(flags, "instr(lower(p.cmdline), '"+sqlQuote(l)+"') > 0")
		}
		for _, w := range word {
			flags = append(flags, "instr(' ' || lower(p.cmdline) || ' ', ' "+sqlQuote(w)+" ') > 0")
		}
		arms = append(arms, "(("+strings.Join(who, " OR ")+") AND ("+strings.Join(flags, " OR ")+"))")
	}
	body := "/* GENERATED BEGIN unsafe */ (" + strings.Join(arms, " OR ") + ") /* GENERATED END unsafe */"
	if !osqueryUnsafe.MatchString(text) {
		return "", errors.New("the agent_tag_unsafe_mode query has no GENERATED BEGIN unsafe marker")
	}
	// the pack is JSON: the SQL, with its double quotes, goes into a JSON string (< and > as they are)
	var enc strings.Builder
	e := json.NewEncoder(&enc)
	e.SetEscapeHTML(false)
	if err := e.Encode(body); err != nil {
		return "", err
	}
	inside := strings.TrimSuffix(enc.String(), "\n")
	return osqueryUnsafe.ReplaceAllLiteralString(text, inside[1:len(inside)-1]), nil
}
