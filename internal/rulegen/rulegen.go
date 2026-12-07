// Package rulegen keeps the agent lists of the detection rules in rules/ in
// step with the agent catalog (catalog/agents.json).
//
// A rule file marks each list it takes from the catalog with a pair of
// comment lines:
//
//	// GENERATED BEGIN kql-names: process names of agents (go run ./cmd/rulegen; edit catalog/agents.json)
//	let KnownAgents = dynamic([ ... ]);
//	// GENERATED END kql-names
//
// The text between the two lines is written by Sync and nothing else: the
// generator replaces it, keeping the indentation of the BEGIN line, and
// 'go test ./rules' fails when a file differs from what Sync would write.
// To add an agent, add it to the catalog and run 'go run ./cmd/rulegen'.
//
// JSON has no comments, so the osquery pack and the Elastic rules are
// rewritten at fixed places instead (see rewriteOsquery and rewriteElastic).
//
// Everything about the lists, such as the quoting of one format and the
// wrapping of its lines, lives here, so a rule file never drifts from its
// siblings. The rule logic around the lists stays hand written.
package rulegen

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
	"github.com/petrhromadka/agent-tag/internal/framework"
)

// Files are the rule files that hold generated blocks, relative to the
// repository root.
var Files = []string{
	"rules/kql/untagged-agent.kql",
	"rules/kql/reconcile-export.kql",
	"rules/kql/verdicts/agent-not-verified.externaldata.kql",
	"rules/kql/verdicts/agent-not-verified.watchlist.kql",
	"rules/kql/verdicts/agentsinfo-owners.externaldata.kql",
	"rules/kql/verdicts/agentsinfo-owners.watchlist.kql",
	"rules/kql/verdicts/llm-egress.externaldata.kql",
	"rules/kql/verdicts/llm-egress.watchlist.kql",
	"rules/sigma/untagged-ai-agent-windows.yml",
	"rules/sigma/untagged-ai-agent-linux.yml",
	"rules/sigma/untagged-ai-agent-macos.yml",
	"rules/sigma/llm-egress-unknown-process.yml",
	"rules/sigma/unsafe-permission-bypass-windows.yml",
	"rules/sigma/unsafe-permission-bypass-linux.yml",
	"rules/sigma/unsafe-permission-bypass-macos.yml",
	"rules/kql/unsafe-permission-bypass.kql",
	"rules/kql/verdicts/unsafe-mode.externaldata.kql",
	"rules/kql/verdicts/unsafe-mode.watchlist.kql",
	"rules/elastic/unsafe-permission-bypass.ndjson",
	"rules/sysmon/agent-tag-sysmon.xml",
	"rules/crowdstrike/untagged-agent.txt",
	"rules/crowdstrike/llm-egress.txt",
	"rules/elastic/llm-egress.ndjson",
	"rules/osquery/agent-tag.conf",
	"rules/sigma/ai-runner-exposed-bind.yml",
	"rules/kql/ai-runner-listening.kql",
	"rules/sigma/agent-config-written-windows.yml",
	"rules/sigma/agent-config-written-linux.yml",
	"rules/sigma/agent-config-written-macos.yml",
	"rules/kql/agent-config-written.kql",
	"rules/elastic/agent-config-written.ndjson",
	"catalog/README.md",
	"docs/attach.md",
}

// blocks maps a block id to the function that writes its lines, without the
// indentation of the BEGIN line.
var blocks = map[string]func(*catalog.Catalog) []string{
	"md-agents-table": mdAgentsTable,
	"md-attach-table": mdAttachTable,

	"kql-names":        func(c *catalog.Catalog) []string { return kqlList("KnownAgents", names(c)) },
	"kql-markers":      func(c *catalog.Catalog) []string { return kqlList("AgentCmdMarkers", markers(c)) },
	"kql-shims":        func(c *catalog.Catalog) []string { return kqlList("AgentShims", shimsOf(c)) },
	"kql-interpreters": func(c *catalog.Catalog) []string { return kqlList("Interpreters", c.Interpreters) },
	"kql-defender":     kqlDefender,
	"kql-llm-hosts":    kqlHosts,

	"sigma-windows-images":    func(c *catalog.Catalog) []string { return sigmaList(winImages(c)) },
	"sigma-windows-markers":   sigmaWindowsMarkers,
	"sigma-windows-shims":     func(c *catalog.Catalog) []string { return sigmaList(shimsOf(c)) },
	"sigma-unix-images":       func(c *catalog.Catalog) []string { return sigmaList(unixImages(c)) },
	"sigma-unix-markers":      func(c *catalog.Catalog) []string { return sigmaList(markers(c)) },
	"sigma-llm-hosts-exact":   func(c *catalog.Catalog) []string { return sigmaList(hostsExact(c)) },
	"sigma-llm-hosts-suffix":  func(c *catalog.Catalog) []string { return sigmaList(suffixHosts(c)) },
	"sigma-llm-hosts-pattern": sigmaPatternHosts,

	"sigma-unsafe-windows": func(c *catalog.Catalog) []string { return sigmaUnsafe(c, true) },
	"sigma-unsafe-unix":    func(c *catalog.Catalog) []string { return sigmaUnsafe(c, false) },
	"kql-unsafe-bypass":    func(c *catalog.Catalog) []string { return kqlUnsafe(c, catalog.ModeBypass, "IsBypass") },
	"kql-unsafe-auto":      func(c *catalog.Catalog) []string { return kqlUnsafe(c, catalog.ModeAutoApprove, "IsAuto") },

	"sigma-runner-env":          func(c *catalog.Catalog) []string { return sigmaList(runnerEnvForms(c)) },
	"sigma-runner-flags":        func(c *catalog.Catalog) []string { return sigmaList(runnerFlagForms(c)) },
	"sigma-runner-images":       func(c *catalog.Catalog) []string { return sigmaList(runnerImages(c)) },
	"sigma-runner-interpreters": func(c *catalog.Catalog) []string { return sigmaList(runnerInterpreterImages(c)) },
	"sigma-runner-markers":      func(c *catalog.Catalog) []string { return sigmaList(runnerMarkers(c)) },
	"kql-runner-names":          func(c *catalog.Catalog) []string { return kqlList("RunnerNames", runnerNames(c)) },
	"kql-runner-markers":        func(c *catalog.Catalog) []string { return kqlList("RunnerMarkers", runnerMarkers(c)) },
	"kql-runner-ports":          func(c *catalog.Catalog) []string { return kqlInts("RunnerPorts", runnerPorts(c)) },

	"sysmon-images":    sysmonImages,
	"sysmon-markers":   sysmonMarkers,
	"sysmon-shims":     sysmonShims,
	"sysmon-llm-hosts": sysmonHosts,

	"crowdstrike-query1":    crowdstrikeQuery1,
	"crowdstrike-query2":    crowdstrikeQuery2,
	"crowdstrike-llm-hosts": crowdstrikeHosts,
	"crowdstrike-llm-hosts-legacy": func(c *catalog.Catalog) []string {
		return prefixAll(inList("DomainName IN ", allHosts(c), "", lineWidth-3), "//     ")
	},
}

var beginRe = regexp.MustCompile(`^(\s*)(?://|#|<!--)\s*GENERATED BEGIN (\S+?)(?::|\s|$)`)

// Sync rewrites the generated blocks of every rule file below root so that
// they list the agents of cat. With write false it only reports: the result
// names the files whose content differs from what Sync would write. A file
// without any block is an error, so a rule cannot lose its markers
// unnoticed.
func Sync(root string, cat *catalog.Catalog, write bool) ([]string, error) {
	fwBytes, err := os.ReadFile(filepath.Join(root, "rules", framework.DataFile))
	if err != nil {
		return nil, err
	}
	fw, err := framework.Parse(fwBytes)
	if err != nil {
		return nil, fmt.Errorf("rules/%s: %w", framework.DataFile, err)
	}
	// The files with catalog blocks, then the other files that carry
	// framework ids, then the documents with the generated framework tables.
	rels := append([]string{}, Files...)
	have := map[string]bool{}
	for _, rel := range rels {
		have[rel] = true
	}
	for _, rel := range append(frameworkFiles(fw), FrameworkDocs...) {
		if !have[rel] {
			rels = append(rels, rel)
			have[rel] = true
		}
	}
	isCatalog := map[string]bool{}
	for _, rel := range Files {
		isCatalog[rel] = true
	}
	isDoc := map[string]bool{}
	for _, rel := range FrameworkDocs {
		isDoc[rel] = true
	}
	isFramework := map[string]bool{}
	for _, rel := range frameworkFiles(fw) {
		isFramework[rel] = true
	}

	var changed []string
	for _, rel := range rels {
		path := filepath.Join(root, filepath.FromSlash(rel))
		data, err := os.ReadFile(path)
		if err != nil {
			return changed, err
		}
		out := string(data)
		if isCatalog[rel] {
			switch rel {
			case "rules/osquery/agent-tag.conf":
				if out, err = rewriteOsquery(out, cat); err == nil {
					if out, err = rewriteOsqueryUnsafe(out, cat); err == nil {
						if out, err = rewriteOsqueryRunners(out, cat); err == nil {
							if out, err = rewriteOsqueryConfig(out, cat); err == nil {
								out, err = rewriteOsqueryFrameworks(out, fw)
							}
						}
					}
				}
			case "rules/elastic/llm-egress.ndjson":
				out, err = rewriteElastic(out, cat)
			case "rules/elastic/unsafe-permission-bypass.ndjson":
				out, err = rewriteElasticUnsafe(out, cat)
			case "rules/elastic/agent-config-written.ndjson":
				out, err = rewriteElasticConfig(out, cat)
			default:
				out, err = Render(out, cat)
			}
			if err != nil {
				return changed, fmt.Errorf("%s: %w", rel, err)
			}
		}
		if isFramework[rel] {
			if out, err = renderFrameworks(rel, out, fw); err != nil {
				return changed, fmt.Errorf("%s: %w", rel, err)
			}
		}
		if isDoc[rel] {
			extra := map[string]func() []string{}
			for id, f := range frameworkDocBlocks {
				extra[id] = func() []string { return f(fw) }
			}
			if out, _, err = render(out, nil, extra, false); err != nil {
				return changed, fmt.Errorf("%s: %w", rel, err)
			}
		}
		if out == string(data) {
			continue
		}
		changed = append(changed, rel)
		if write {
			if err := os.WriteFile(path, []byte(out), 0o644); err != nil { //nolint:gosec // generated detection rules are source files of this repository
				return changed, err
			}
		}
	}
	return changed, nil
}

// Render returns text with every generated block rewritten for cat. The
// framework blocks (see frameworks.go) are left as they are.
func Render(text string, cat *catalog.Catalog) (string, error) {
	out, _, err := render(text, cat, nil, true)
	return out, err
}

// render rewrites the generated blocks of text: a block id in extra is written
// by the function there, any other from the catalog blocks when cat is set.
// A block that neither can write is copied as it is, so that the catalog pass
// and the framework pass can each run on a file that holds both kinds. With
// need set, a text without any block is an error. The result says how many
// blocks it wrote.
func render(text string, cat *catalog.Catalog, extra map[string]func() []string, need bool) (string, int, error) {
	lines := strings.Split(text, "\n")
	var out []string
	found := 0
	for i := 0; i < len(lines); i++ {
		m := beginRe.FindStringSubmatch(lines[i])
		if m == nil {
			out = append(out, lines[i])
			continue
		}
		indent, id := m[1], m[2]
		var emit func() []string
		if f := extra[id]; f != nil {
			emit = f
		} else if f := blocks[id]; f != nil && cat != nil {
			emit = func() []string { return f(cat) }
		} else if cat != nil && !isFrameworkBlock(id) {
			return "", 0, fmt.Errorf("line %d: unknown generated block %q", i+1, id)
		}
		end := -1
		for j := i + 1; j < len(lines); j++ {
			if strings.Contains(lines[j], "GENERATED END "+id) {
				end = j
				break
			}
		}
		if end < 0 {
			return "", 0, fmt.Errorf("line %d: block %q has no GENERATED END line", i+1, id)
		}
		if emit == nil {
			out = append(out, lines[i:end+1]...)
			i = end
			continue
		}
		out = append(out, lines[i])
		for _, l := range emit() {
			if l == "" {
				out = append(out, "")
			} else {
				out = append(out, indent+l)
			}
		}
		out = append(out, lines[end])
		i = end
		found++
	}
	if need && found == 0 {
		return "", 0, errors.New("no GENERATED BEGIN block (were the markers removed?)")
	}
	return strings.Join(out, "\n"), found, nil
}

// isFrameworkBlock says whether a block id belongs to the framework data
// (rules/frameworks.json) and not to the catalog.
func isFrameworkBlock(id string) bool {
	if id == frameworksID {
		return true
	}
	_, ok := frameworkDocBlocks[id]
	return ok
}

// BlockIDs returns the block ids a rule file may use, sorted.
func BlockIDs() []string {
	ids := make([]string, 0, len(blocks))
	for id := range blocks {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// names returns the agents' process names in catalog order. An entry
// without process names (an editor extension) adds none.
// names lists the process names of the agents the untagged-agent rules look
// for. A local model runner (class runner) is left out: its own rules look
// for how it listens (runner.go), and a rule for every runner start would
// bury the agents.
func names(c *catalog.Catalog) []string {
	var out []string
	for _, a := range c.Agents {
		if a.IsRunner() {
			continue
		}
		out = append(out, a.ProcessNames...)
	}
	return out
}

func winImages(c *catalog.Catalog) []string {
	var out []string
	for _, n := range names(c) {
		if strings.HasSuffix(strings.ToLower(n), ".exe") {
			out = append(out, `\`+n)
		}
	}
	return out
}

func unixImages(c *catalog.Catalog) []string {
	var out []string
	for _, n := range names(c) {
		if !strings.HasSuffix(strings.ToLower(n), ".exe") {
			out = append(out, "/"+n)
		}
	}
	return out
}

func markers(c *catalog.Catalog) []string {
	var out []string
	for _, a := range c.Agents {
		if a.IsRunner() {
			continue
		}
		out = append(out, a.CmdlineMarkers...)
	}
	return out
}

func shimsOf(c *catalog.Catalog) []string {
	var out []string
	for _, a := range c.Agents {
		if a.IsRunner() {
			continue
		}
		out = append(out, a.Shims...)
	}
	return out
}

// quote writes s as a double quoted string.
func quote(s string) string { return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"` }

func quoteAll(items []string) []string {
	q := make([]string, len(items))
	for i, it := range items {
		q[i] = quote(it)
	}
	return q
}

// lineWidth is how far a wrapped line may reach.
const lineWidth = 100

// wrap joins items with ", " into lines of at most width columns, counting
// the indent that the caller adds in front.
func wrap(items []string, indent, width int) []string {
	var lines []string
	cur := ""
	for _, it := range items {
		switch {
		case cur == "":
			cur = it
		case indent+len(cur)+2+len(it) > width:
			lines = append(lines, cur)
			cur = it
		default:
			cur += ", " + it
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	for i := 0; i+1 < len(lines); i++ {
		lines[i] += ","
	}
	return lines
}

// kqlList writes "let <name> = dynamic([ ... ]);" with the items wrapped.
func kqlList(name string, items []string) []string {
	if len(items) == 0 {
		return []string{"let " + name + " = dynamic([]);"}
	}
	out := []string{"let " + name + " = dynamic(["}
	for _, l := range wrap(quoteAll(items), 4, lineWidth) {
		out = append(out, "    "+l)
	}
	return append(out, "]);")
}

// kqlDefender writes the arms of the case() that maps an agent to the name
// Defender gives it in AgentsInfo, one arm per agent that has one.
func kqlDefender(c *catalog.Catalog) []string {
	var out []string
	for _, a := range c.Agents {
		var conds []string
		if len(a.ProcessNames) > 0 {
			conds = append(conds, "FileName in~ ("+strings.Join(quoteAll(a.ProcessNames), ", ")+")")
		}
		switch len(a.CmdlineMarkers) {
		case 0:
		case 1:
			conds = append(conds, "CmdNorm has "+quote(a.CmdlineMarkers[0]))
		default:
			conds = append(conds, "CmdNorm has_any ("+strings.Join(quoteAll(a.CmdlineMarkers), ", ")+")")
		}
		if a.DefenderName == "" || len(conds) == 0 {
			continue
		}
		arm := ", " + quote(a.DefenderName) + ","
		if one := strings.Join(conds, " or ") + arm; len(one)+8 <= lineWidth {
			out = append(out, one)
			continue
		}
		for i, cnd := range conds {
			if i > 0 {
				cnd = "    or " + cnd
			}
			out = append(out, cnd)
		}
		out[len(out)-1] += arm
	}
	return out
}

// Model API hosts of the catalog, by the shape of the match a rule needs: an
// exact name, a suffix (*<suffix>), or a prefix and a suffix.
func allHosts(c *catalog.Catalog) []string { return quoteAll(c.LLMDomains()) }

func hostsExact(c *catalog.Catalog) []string {
	var out []string
	for _, h := range c.LLMDomains() {
		if !strings.Contains(h, "*") {
			out = append(out, h)
		}
	}
	return out
}

func suffixHosts(c *catalog.Catalog) []string {
	var out []string
	for _, h := range c.LLMDomains() {
		if pre, post, ok := strings.Cut(h, "*"); ok && pre == "" {
			out = append(out, post)
		}
	}
	return out
}

// patternHosts returns the prefix and suffix pairs, sorted by prefix.
func patternHosts(c *catalog.Catalog) [][2]string {
	var out [][2]string
	for _, h := range c.LLMDomains() {
		if pre, post, ok := strings.Cut(h, "*"); ok && pre != "" && post != "" {
			out = append(out, [2]string{pre, post})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// kqlHosts writes the model API host filter of the LLM egress rule.
func kqlHosts(c *catalog.Catalog) []string {
	lines := wrap(quoteAll(hostsExact(c)), 8, lineWidth)
	out := []string{"| where Host in~ ("}
	for i, l := range lines {
		l = "        " + l
		if i == len(lines)-1 {
			l += ")"
		}
		out = append(out, l)
	}
	for _, s := range suffixHosts(c) {
		out = append(out, fmt.Sprintf("    or (Host endswith %s and strlen(Host) > %d)", quote(s), len(s)))
	}
	for _, p := range patternHosts(c) {
		out = append(out, fmt.Sprintf("    or (Host startswith %s and Host endswith %s and strlen(Host) > %d)",
			quote(p[0]), quote(p[1]), len(p[0])+len(p[1])))
	}
	return out
}

func sigmaList(items []string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = "- '" + strings.ReplaceAll(it, "'", "''") + "'"
	}
	return out
}

// sigmaWindowsMarkers lists the markers with their forward slashes, then the
// package paths with Windows separators.
func sigmaWindowsMarkers(c *catalog.Catalog) []string {
	out := sigmaList(markers(c))
	var back []string
	for _, m := range markers(c) {
		if strings.Contains(m, "/") {
			back = append(back, strings.ReplaceAll(m, "/", `\`))
		}
	}
	if len(back) > 0 {
		out = append(out, `# the same package paths with Windows separators (node_modules\@scope\name)`)
		out = append(out, sigmaList(back)...)
	}
	return out
}

func sigmaPatternHosts(c *catalog.Catalog) []string {
	var out []string
	for _, p := range patternHosts(c) {
		out = append(out, "- QueryName|startswith: '"+p[0]+"'", "  QueryName|endswith: '"+p[1]+"'")
	}
	return out
}

func xmlEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func sysmonImages(c *catalog.Catalog) []string {
	var out []string
	for _, n := range winImages(c) {
		out = append(out, `<Image name="AI agent" condition="end with">`+xmlEscape(n)+`</Image>`)
	}
	return out
}

// sysmonMarkers writes each marker, and for one with a slash the same text
// with backslashes, because Sysmon matches the command line as written.
func sysmonMarkers(c *catalog.Catalog) []string {
	var out []string
	add := func(m string) {
		out = append(out, `<CommandLine name="AI agent package" condition="contains">`+xmlEscape(m)+`</CommandLine>`)
	}
	for _, m := range markers(c) {
		add(m)
		if strings.Contains(m, "/") {
			add(strings.ReplaceAll(m, "/", `\`))
		}
	}
	return out
}

func sysmonShims(c *catalog.Catalog) []string {
	var out []string
	for _, s := range shimsOf(c) {
		out = append(out, `<CommandLine name="AI agent shim" condition="contains">`+xmlEscape(s)+`</CommandLine>`)
	}
	return out
}

func sysmonHosts(c *catalog.Catalog) []string {
	var out []string
	add := func(cond, h string) {
		out = append(out, `<QueryName condition="`+cond+`">`+xmlEscape(h)+`</QueryName>`)
	}
	for _, h := range hostsExact(c) {
		add("is", h)
	}
	for _, h := range suffixHosts(c) {
		add("end with", h)
	}
	for _, p := range patternHosts(c) {
		add("begin with", p[0])
	}
	return out
}

// inList writes `<head>("a", "b", ...)<tail>` wrapped to width, with the
// continuation lines under the first item.
func inList(head string, items []string, tail string, width int) []string {
	open := head + "("
	pad := strings.Repeat(" ", len(open))
	lines := wrap(quoteAllIfNeeded(items), len(open), width)
	if len(lines) == 0 {
		return []string{open + ")" + tail}
	}
	for i := range lines {
		if i == 0 {
			lines[i] = open + lines[i]
		} else {
			lines[i] = pad + lines[i]
		}
	}
	lines[len(lines)-1] += ")" + tail
	return lines
}

// quoteAllIfNeeded leaves items that are quoted already (allHosts) alone.
func quoteAllIfNeeded(items []string) []string {
	out := make([]string, len(items))
	for i, it := range items {
		if strings.HasPrefix(it, `"`) {
			out[i] = it
		} else {
			out[i] = quote(it)
		}
	}
	return out
}

func prefixAll(lines []string, p string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = p + l
	}
	return out
}

// crowdstrikeQuery1 writes the agent filter of the first CrowdStrike query:
// the agents by name, an interpreter running an agent package, and a search
// that leaves out agents started by an agent-tag launcher or by an agent.
func crowdstrikeQuery1(c *catalog.Catalog) []string {
	out := []string{"event_simpleName=ProcessRollup2"}
	byName := inList("(FileName IN ", names(c), "", lineWidth-4)
	var conds []string
	for _, m := range markers(c) {
		conds = append(conds, `CommandLine="*`+m+`*"`)
	}
	if len(conds) == 0 {
		byName[len(byName)-1] += ")"
		out = append(out, prefixAll(byName, "    ")...)
	} else {
		out = append(out, prefixAll(byName, "    ")...)
		out = append(out, prefixAll(inList("OR (FileName IN ", c.Interpreters, "", lineWidth-5), "     ")...)
		var lines []string
		cur := "AND ("
		first := true
		for _, cnd := range conds {
			switch {
			case first:
				cur += cnd
				first = false
			case 9+len(cur)+4+len(cnd) > lineWidth-2:
				lines = append(lines, cur)
				cur = "     OR " + cnd
			default:
				cur += " OR " + cnd
			}
		}
		lines = append(lines, cur)
		lines[len(lines)-1] += ")))"
		out = append(out, prefixAll(lines, "         ")...)
	}
	parents := append(append([]string{}, c.Launchers...), names(c)...)
	return append(out, inList("| search NOT ParentBaseFileName IN ", parents, "", lineWidth)...)
}

// crowdstrikeQuery2 writes the agent filter of the commented second query.
func crowdstrikeQuery2(c *catalog.Catalog) []string {
	out := []string{"// event_simpleName=ProcessRollup2"}
	return append(out, prefixAll(inList("(FileName IN ", names(c), ")", lineWidth-6), "//     ")...)
}

// crowdstrikeHosts writes the model API host list of the LLM egress search.
func crowdstrikeHosts(c *catalog.Catalog) []string {
	hosts := allHostsWithWildcards(c)
	out := []string{"| in(DomainName, ignoreCase=true, values=["}
	lines := wrap(quoteAll(hosts), 4, lineWidth)
	for i, l := range lines {
		if i == len(lines)-1 {
			l += "])"
		}
		out = append(out, "    "+l)
	}
	return out
}

func allHostsWithWildcards(c *catalog.Catalog) []string { return c.LLMDomains() }

// osqueryAgents matches the WHERE clause of the agent_tag_agents query,
// which holds the three agent lists.
var osqueryAgents = regexp.MustCompile(`WHERE \(p\.name IN \(.*?\) AND COALESCE\(pp\.name, ''\) NOT IN \([^)]*\);`)

// rewriteOsquery rewrites the agent lists of the osquery pack's
// agent_tag_agents query: the names, the interpreters with the markers
// (osquery LIKE: _ stands for / and \), and the names of the parents.
func rewriteOsquery(text string, c *catalog.Catalog) (string, error) {
	q := func(items []string) string {
		s := make([]string, len(items))
		for i, it := range items {
			s[i] = "'" + it + "'"
		}
		return strings.Join(s, ", ")
	}
	var likes []string
	for _, m := range markers(c) {
		likes = append(likes, "p.cmdline LIKE '%"+strings.ReplaceAll(m, "/", "_")+"%'")
	}
	where := "WHERE (p.name IN (" + q(names(c)) + ")"
	if len(likes) > 0 {
		where += " OR (p.name IN (" + q(c.Interpreters) + ") AND (" + strings.Join(likes, " OR ") + "))"
	}
	where += ") AND COALESCE(pp.name, '') NOT IN (" + q(names(c)) + ");"
	if !osqueryAgents.MatchString(text) {
		return "", errors.New("the agent_tag_agents query has no agent WHERE clause in the expected form")
	}
	return osqueryAgents.ReplaceAllLiteralString(text, where), nil
}

// elasticHosts matches the model API host condition of the two Elastic
// rules, inside the JSON string of their ES|QL query.
var elasticHosts = regexp.MustCompile(`\(dns_name IN \(.*?\)\\n\| WHERE NOT proc_name`)

// rewriteElastic rewrites the host list of both rules in the NDJSON file.
func rewriteElastic(text string, c *catalog.Catalog) (string, error) {
	esc := func(s string) string { return `\"` + s + `\"` }
	var exact []string
	for _, h := range hostsExact(c) {
		exact = append(exact, esc(h))
	}
	cond := `(dns_name IN (` + strings.Join(exact, ", ") + `)`
	var condSb607 strings.Builder
	for _, h := range c.LLMDomains() {
		if strings.Contains(h, "*") {
			condSb607.WriteString(` OR dns_name LIKE ` + esc(h))
		}
	}
	cond += condSb607.String()
	cond += `)\n| WHERE NOT proc_name`
	if !elasticHosts.MatchString(text) {
		return "", errors.New("no dns_name host condition in the expected form")
	}
	return elasticHosts.ReplaceAllLiteralString(text, cond), nil
}
