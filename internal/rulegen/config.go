package rulegen

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
)

// Agent configuration written by a process that is not the agent (v64): the
// rules list the configuration paths of the catalog (the config member of each
// agent and the classes of category agent-config in
// catalog/sensitive-paths.json) and leave out the agents' own images, the
// editors of the catalog and the trusted writers of the classifier.
//
// A path of the catalog is a pattern (see catalog.Sensitive). A rule can only
// test a path by its end or by a directory in it, so each pattern becomes one of
//
//   - a file: the pattern with "~" or the project directory stripped, as the end
//     of the path ("/.claude/settings.json");
//   - a directory: the part of a pattern with a wildcard, or of a skills
//     directory, before its first wildcard element ("/.claude/rules/"), as a
//     part of the path.
//
// A file or directory that only exists on one operating system (an absolute path
// of Linux, a Windows drive) is left out of the lists of the others.

// configLists returns the files and directories of the agent configuration
// patterns, with the separator sep, for the OS: "windows", "linux" or "macos".
func configLists(c *catalog.Catalog, os string) (files, dirs []string) {
	seenF, seenD := map[string]bool{}, map[string]bool{}
	sep := "/"
	if os == "windows" {
		sep = `\`
	}
	add := func(list *[]string, seen map[string]bool, s string) {
		s = strings.ReplaceAll(s, "/", sep)
		if !seen[s] {
			seen[s] = true
			*list = append(*list, s)
		}
	}
	for _, h := range c.Sensitive.Patterns(catalog.SensitiveAgentConfig) {
		p := h.Pattern
		winAbs := len(p) >= 3 && (p[1] == ':' && p[2] == '/') // C:/..., ?:/...
		unixAbs := strings.HasPrefix(p, "/")
		switch {
		case winAbs:
			if os != "windows" {
				continue
			}
			p = p[2:] // the drive is whatever it is: "/ProgramData/x", "/Program Files/x"
		case unixAbs:
			if os == "windows" {
				continue
			}
			if strings.HasPrefix(p, "/Library/") && os != "macos" {
				continue
			}
		case strings.HasPrefix(p, "~/"):
			p = "/" + p[2:]
		default:
			p = "/" + p
		}
		if h.Kind == catalog.ConfigSkills && !strings.ContainsAny(p, "*?") {
			add(&dirs, seenD, p+"/")
			continue
		}
		if i := strings.IndexAny(p, "*?"); i >= 0 {
			if j := strings.LastIndexByte(p[:i], '/'); j >= 0 {
				add(&dirs, seenD, p[:j+1])
			}
			continue
		}
		add(&files, seenF, p)
	}
	return files, dirs
}

// configTrusted returns the image names a configuration write by is left
// alone: the editors of the catalog and the classifier's trusted writers, as
// the image forms of the OS (a leading separator and the name).
func configTrusted(c *catalog.Catalog, os string) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range [][]string{c.Editors, c.Sensitive.TrustedWriterNames()} {
		for _, n := range list {
			isExe := strings.HasSuffix(strings.ToLower(n), ".exe")
			if (os == "windows") != isExe {
				continue
			}
			f := "/" + n
			if os == "windows" {
				f = `\` + n
			}
			if !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	return out
}

func configNames(c *catalog.Catalog) []string {
	var out []string
	seen := map[string]bool{}
	for _, list := range [][]string{c.Editors, c.Sensitive.TrustedWriterNames()} {
		for _, n := range list {
			if !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

func init() {
	for _, os := range []string{"windows", "linux", "macos"} {
		blocks["sigma-config-files-"+os] = func(c *catalog.Catalog) []string {
			f, _ := configLists(c, os)
			return sigmaList(f)
		}
		blocks["sigma-config-dirs-"+os] = func(c *catalog.Catalog) []string {
			_, d := configLists(c, os)
			return sigmaList(d)
		}
		blocks["sigma-config-trusted-"+os] = func(c *catalog.Catalog) []string { return sigmaList(configTrusted(c, os)) }
	}
	blocks["sysmon-config-paths"] = sysmonConfigPaths
	blocks["kql-config-paths"] = kqlConfigPaths
	blocks["kql-config-pms"] = kqlConfigPMs
	blocks["kql-config-trusted"] = func(c *catalog.Catalog) []string { return kqlList("ConfigTrusted", configNames(c)) }
}

// sysmonConfigPaths writes the FileCreate filter that logs the writes the
// rules look at: event 11 for each configuration file and directory.
func sysmonConfigPaths(c *catalog.Catalog) []string {
	files, dirs := configLists(c, "windows")
	var out []string
	for _, f := range files {
		out = append(out, `<TargetFilename name="agent configuration" condition="end with">`+xmlEscape(f)+`</TargetFilename>`)
	}
	for _, d := range dirs {
		out = append(out, `<TargetFilename name="agent configuration" condition="contains">`+xmlEscape(d)+`</TargetFilename>`)
	}
	return out
}

// kqlConfigPaths writes the list of the KQL rule: the configuration files of
// every OS (the path of an event, with its separators turned into "/", ends with
// one) and the directories (it holds one: they end with "/"). Linux, macOS and
// Windows paths are in one list, a Defender table can hold all three.
func kqlConfigPaths(c *catalog.Catalog) []string {
	var all []string
	for _, os := range []string{"linux", "macos", "windows"} {
		f, d := configLists(c, os)
		all = append(all, slashed(f)...)
		all = append(all, slashed(d)...)
	}
	return kqlList("ConfigPaths", dedupe(all))
}

// kqlConfigPMs writes the package managers that run install scripts.
func kqlConfigPMs(c *catalog.Catalog) []string {
	if c.Lifecycle == nil {
		return kqlList("PackageManagers", nil)
	}
	return kqlList("PackageManagers", c.Lifecycle.PackageManagers)
}

func slashed(list []string) []string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = strings.ReplaceAll(s, `\`, "/")
	}
	return out
}

// ---- Elastic and osquery: JSON files whose queries hold the markers

// configMarker matches the generated part of a query between its markers.
var configMarker = regexp.MustCompile(`(?s)/\* GENERATED BEGIN config \*/.*?/\* GENERATED END config \*/`)

// eqlConfigQuery is the file condition of the EQL rule: a write of a
// configuration file by a process that is not an agent, an editor or a trusted
// writer. Wildcards in EQL are "*" in a like~ list.
func eqlConfigQuery(c *catalog.Catalog) string {
	q := func(s string) string {
		return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
	}
	var paths []string
	for _, os := range []string{"linux", "windows"} {
		f, d := configLists(c, os)
		for _, x := range f {
			paths = append(paths, q("*"+x))
		}
		for _, x := range d {
			paths = append(paths, q("*"+x+"*"))
		}
	}
	paths = dedupe(paths)
	var who []string
	for _, n := range names(c) {
		who = append(who, q(n))
	}
	for _, n := range configNames(c) {
		who = append(who, q(n))
	}
	who = dedupe(who)
	return "file where event.action in (\"creation\", \"overwrite\", \"rename\", \"modification\")\n" +
		"  and file.path like~ (" + strings.Join(paths, ", ") + ")\n" +
		"  and not process.name : (" + strings.Join(who, ", ") + ")"
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// rewriteElasticConfig rewrites the generated part of the EQL rule of
// elastic/agent-config-written.ndjson.
func rewriteElasticConfig(text string, c *catalog.Catalog) (string, error) {
	repl := `/* GENERATED BEGIN config */\n` + jsonString(eqlConfigQuery(c)) + `\n/* GENERATED END config */`
	if !configMarker.MatchString(text) {
		return "", errors.New("no GENERATED BEGIN config marker in the query")
	}
	return configMarker.ReplaceAllLiteralString(text, repl), nil
}

// osqueryConfigWhere is the WHERE condition of the osquery query: a write of
// a configuration file by an executable that is not an agent, an editor or a
// trusted writer. "_" in a LIKE pattern matches both separators.
func osqueryConfigWhere(c *catalog.Catalog) string {
	f, d := configLists(c, "linux")
	wf, wd := configLists(c, "windows")
	var likes []string
	seen := map[string]bool{}
	like := func(col, pat string) {
		pat = strings.ReplaceAll(pat, `\`, "_")
		pat = strings.ReplaceAll(strings.ReplaceAll(pat, "/", "_"), "'", "''")
		l := col + " LIKE '" + pat + "'"
		if !seen[l] {
			seen[l] = true
			likes = append(likes, l)
		}
	}
	for _, x := range append(f, wf...) {
		like("f.path", "%"+x)
		like("f.dest_path", "%"+x)
	}
	for _, x := range append(d, wd...) {
		like("f.path", "%"+x+"%")
		like("f.dest_path", "%"+x+"%")
	}
	var excl []string
	seenE := map[string]bool{}
	for _, list := range [][]string{names(c), configNames(c)} {
		for _, n := range list {
			e := "f.executable LIKE '%_" + strings.ReplaceAll(n, "'", "''") + "'"
			if !seenE[e] {
				seenE[e] = true
				excl = append(excl, e)
			}
		}
	}
	return "f.operation IN ('write', 'creat', 'truncate', 'rename', 'link', 'symlink') AND (" + strings.Join(likes, " OR ") + ") AND NOT (" + strings.Join(excl, " OR ") + ")"
}

func rewriteOsqueryConfig(text string, c *catalog.Catalog) (string, error) {
	repl := "/* GENERATED BEGIN config */ " + jsonString(osqueryConfigWhere(c)) + " /* GENERATED END config */"
	if !configMarker.MatchString(text) {
		return "", fmt.Errorf("the agent_tag_config_written query has no GENERATED BEGIN config marker")
	}
	return configMarker.ReplaceAllLiteralString(text, repl), nil
}
