package rules_test

import (
	"encoding/xml"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/catalog"
)

func loadCatalog(t *testing.T) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Load("../catalog/agents.json")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// block returns the lines of one detection block of a Sigma rule: from the
// line "    <key>:" up to the next line indented by four spaces.
func block(t *testing.T, text, key string) string {
	t.Helper()
	lines := strings.Split(text, "\n")
	var out []string
	in := false
	next := regexp.MustCompile(`^    [A-Za-z_]+:`)
	for _, l := range lines {
		switch {
		case strings.HasPrefix(l, "    "+key+":"):
			in = true
		case in && (next.MatchString(l) || (l != "" && !strings.HasPrefix(l, "  "))):
			in = false
		}
		if in {
			out = append(out, l)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no block %q in the rule", key)
	}
	return strings.Join(out, "\n")
}

// The LLM egress rule lists every model API host of the catalog (a host
// with a * as a suffix or as a prefix and a suffix, in its own block),
// leaves out every browser and editor of the catalog by file name (the
// Windows image names; names without .exe are Linux and macOS names, and
// Sysmon event 22 exists only on Windows), and leaves out the catalog's
// own agents.
func TestSigmaEgressRule(t *testing.T) {
	cat := loadCatalog(t)
	const file = "sigma/llm-egress-unknown-process.yml"
	rule := read(t, file)
	if !strings.Contains(rule, "category: dns_query") || !strings.Contains(rule, "product: windows") {
		t.Errorf("%s: want logsource category dns_query and product windows (Sysmon event 22)", file)
	}
	exact, suffix, pattern := block(t, rule, "selection_host_exact"), block(t, rule, "selection_host_suffix"), block(t, rule, "selection_host_pattern")
	for _, h := range cat.LLMDomains() {
		pre, post, wild := strings.Cut(h, "*")
		switch {
		case !wild:
			if !strings.Contains(exact, "'"+h+"'") {
				t.Errorf("%s: selection_host_exact lacks %s (EXTEND HERE)", file, h)
			}
		case pre == "":
			if !strings.Contains(suffix, "'"+post+"'") {
				t.Errorf("%s: selection_host_suffix lacks %s for %s (EXTEND HERE)", file, post, h)
			}
		case post == "":
			t.Errorf("%s: host %s ends in *, which the rule has no block for", file, h)
		default:
			if !strings.Contains(pattern, "startswith: '"+pre+"'") || !strings.Contains(pattern, "endswith: '"+post+"'") {
				t.Errorf("%s: selection_host_pattern lacks %s...%s for %s (EXTEND HERE)", file, pre, post, h)
			}
		}
	}
	for _, b := range cat.Browsers {
		if strings.HasSuffix(b, ".exe") && !strings.Contains(block(t, rule, "filter_browsers"), `'\`+b+"'") {
			t.Errorf("%s: filter_browsers lacks %s (EXTEND HERE)", file, b)
		}
	}
	for _, e := range cat.Editors {
		if strings.HasSuffix(e, ".exe") && !strings.Contains(block(t, rule, "filter_editors"), `'\`+e+"'") {
			t.Errorf("%s: filter_editors lacks %s (EXTEND HERE)", file, e)
		}
	}
	for _, a := range cat.Agents {
		if a.IsRunner() {
			continue // a local model runner has its own rules (runner.go in rulegen) and no permission prompts
		}
		for _, n := range a.ProcessNames {
			if strings.HasSuffix(n, ".exe") && !strings.Contains(block(t, rule, "filter_catalog_agents"), `'\`+n+"'") {
				t.Errorf("%s: filter_catalog_agents lacks %s (EXTEND HERE)", file, n)
			}
		}
	}
}

// Every Windows catalog shim is in the Windows untagged rule.
func TestSigmaWindowsShims(t *testing.T) {
	cat := loadCatalog(t)
	rule := block(t, read(t, "sigma/untagged-ai-agent-windows.yml"), "selection_shim")
	for _, a := range cat.Agents {
		for _, s := range a.Shims {
			if !strings.Contains(rule, "'"+s+"'") {
				t.Errorf("sigma/untagged-ai-agent-windows.yml: selection_shim lacks %s for %s (EXTEND HERE)", s, a.Name)
			}
		}
	}
}

// A rule whose image or path values are those of one OS declares that OS as
// its product; a rule that lists both forms (the same logic on every OS,
// one list of key ids to keep) or none has no product; a rule that reads a
// Sysmon-only field (Hashes, QueryName) is a Windows rule. Every rule is
// experimental, has a level and false positives, and the ids are unique.
func TestSigmaProducts(t *testing.T) {
	files, err := filepath.Glob("sigma/*.yml")
	if err != nil || len(files) < 9 {
		t.Fatalf("found %d Sigma rules (%v), want at least 9", len(files), err)
	}
	winForm, unixForm := regexp.MustCompile(`'\\[^']*'`), regexp.MustCompile(`'/[^']*'`)
	productRe := regexp.MustCompile(`(?m)^    product: (\w+)$`)
	idRe := regexp.MustCompile(`(?m)^id: (\S+)$`)
	ids := map[string]string{}
	for _, f := range files {
		text := read(t, f)
		product := ""
		if m := productRe.FindStringSubmatch(text); m != nil {
			product = m[1]
		}
		win, unix := winForm.MatchString(text), unixForm.MatchString(text)
		sysmonOnly := strings.Contains(text, "\n    Hashes") || strings.Contains(text, "Hashes|") || strings.Contains(text, "QueryName")
		switch {
		case sysmonOnly && product != "windows":
			t.Errorf("%s: reads a Sysmon-only field, so it needs product: windows (has %q)", f, product)
		case win && !unix && product != "windows":
			t.Errorf("%s: only Windows image forms, so it needs product: windows (has %q)", f, product)
		case unix && !win && product != "linux" && product != "macos":
			t.Errorf("%s: only Unix image forms, so it needs product: linux or macos (has %q)", f, product)
		case win && unix && product != "":
			t.Errorf("%s: lists both forms, so it must have no product (has %q)", f, product)
		case product == "linux" && win, product == "macos" && win:
			t.Errorf("%s: a %s rule lists Windows image forms", f, product)
		}
		for _, w := range []string{"status: experimental", "\nlevel: ", "\nfalsepositives:", "not tested"} {
			if !strings.Contains(strings.ToLower(text), strings.ToLower(w)) {
				t.Errorf("%s: lacks %q", f, strings.TrimSpace(w))
			}
		}
		if m := idRe.FindStringSubmatch(text); m == nil {
			t.Errorf("%s: no id", f)
		} else if other, dup := ids[m[1]]; dup {
			t.Errorf("%s: id %s is also used by %s", f, m[1], other)
		} else {
			ids[m[1]] = f
		}
	}
}

// The three untagged rules are one rule per OS: the same detection with the
// image forms of that OS.
func TestSigmaUntaggedPerOS(t *testing.T) {
	for file, product := range map[string]string{
		"sigma/untagged-ai-agent-windows.yml": "windows",
		"sigma/untagged-ai-agent-linux.yml":   "linux",
		"sigma/untagged-ai-agent-macos.yml":   "macos",
	} {
		if !strings.Contains(read(t, file), "\n    product: "+product+"\n") {
			t.Errorf("%s: want product %s", file, product)
		}
	}
}

// sysmonConfig is the part of rules/sysmon/agent-tag-sysmon.xml the tests read.
type sysmonConfig struct {
	Hashes string `xml:"HashAlgorithms"`
	Groups []struct {
		Events []struct {
			XMLName xml.Name
			OnMatch string `xml:"onmatch,attr"`
			Rules   []struct {
				XMLName   xml.Name
				Condition string `xml:"condition,attr"`
				Value     string `xml:",chardata"`
			} `xml:",any"`
		} `xml:",any"`
	} `xml:"EventFiltering>RuleGroup"`
}

// has reports whether the config has a rule of the event, field and
// condition with this value, in an include group.
func (c *sysmonConfig) has(event, field, condition, value string) bool {
	for _, g := range c.Groups {
		for _, e := range g.Events {
			if e.XMLName.Local != event || e.OnMatch != "include" {
				continue
			}
			for _, r := range e.Rules {
				if r.XMLName.Local == field && r.Condition == condition && r.Value == value {
					return true
				}
			}
		}
	}
	return false
}

// The Sysmon config hashes with SHA256, filters DNS by every model API host
// of the catalog and process creation by every catalog process name, marker
// and shim, and watches the marker directory.
func TestSysmonConfig(t *testing.T) {
	const file = "sysmon/agent-tag-sysmon.xml"
	var cfg sysmonConfig
	if err := xml.Unmarshal([]byte(read(t, file)), &cfg); err != nil {
		t.Fatalf("%s: %v", file, err)
	}
	if !strings.Contains(strings.ToUpper(cfg.Hashes), "SHA256") {
		t.Errorf("%s: HashAlgorithms is %q, the launcher hash rule needs SHA256", file, cfg.Hashes)
	}
	cat := loadCatalog(t)
	for _, h := range cat.LLMDomains() {
		pre, post, wild := strings.Cut(h, "*")
		var ok bool
		switch {
		case !wild:
			ok = cfg.has("DnsQuery", "QueryName", "is", h)
		default:
			ok = (post != "" && cfg.has("DnsQuery", "QueryName", "end with", post)) ||
				(pre != "" && cfg.has("DnsQuery", "QueryName", "begin with", pre))
		}
		if !ok {
			t.Errorf("%s: the DnsQuery filter does not list the model API host %s", file, h)
		}
	}
	for _, a := range cat.Agents {
		if a.IsRunner() {
			continue // a local model runner has its own rules (runner.go in rulegen) and no permission prompts
		}
		for _, n := range a.ProcessNames {
			if strings.HasSuffix(n, ".exe") && !cfg.has("ProcessCreate", "Image", "end with", `\`+n) {
				t.Errorf("%s: the ProcessCreate filter lacks the image %s", file, n)
			}
		}
		for _, m := range a.CmdlineMarkers {
			for _, form := range []string{m, strings.ReplaceAll(m, "/", `\`)} {
				if !cfg.has("ProcessCreate", "CommandLine", "contains", form) {
					t.Errorf("%s: the ProcessCreate filter lacks the command line marker %s", file, form)
				}
			}
		}
		for _, s := range a.Shims {
			if !cfg.has("ProcessCreate", "CommandLine", "contains", s) {
				t.Errorf("%s: the ProcessCreate filter lacks the shim %s", file, s)
			}
		}
	}
	for _, l := range cat.Launchers {
		if strings.HasSuffix(l, ".exe") && !cfg.has("ProcessCreate", "Image", "end with", `\`+l) {
			t.Errorf("%s: the ProcessCreate filter lacks the launcher %s", file, l)
		}
	}
	for _, ev := range []string{"FileCreate", "FileDeleteDetected"} {
		if !cfg.has(ev, "TargetFilename", "contains", `\agent-tag\active\`) {
			t.Errorf("%s: the %s filter lacks the marker directory", file, ev)
		}
	}
}
