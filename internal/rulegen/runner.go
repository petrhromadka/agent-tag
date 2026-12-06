package rulegen

import (
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/catalog"
)

// The rules for local model runners (class runner, docs/runners.md). They look
// for what a sensor can see of a runner that is exposed: a start with a
// wildcard bind address on its command line or in the environment a command
// line sets, and a listening socket on a non-loopback address. A bind (Sysmon
// event 3 records connections, not binds) is only in the telemetry of
// sensors that record listening sockets, such as Defender's
// ListeningConnectionCreated and osquery's listening_ports.

// wildcards are the bind values that accept connections on every interface.
// A bare "::" is left out of the command line forms: it would match "::1".
var wildcards = []string{"0.0.0.0", "[::]"}

// runners returns the runner entries of the catalog.
func runners(c *catalog.Catalog) []*catalog.Agent { return c.Runners() }

// runnerNames lists the image names of the runners, every operating system.
func runnerNames(c *catalog.Catalog) []string {
	var out []string
	for _, a := range runners(c) {
		out = append(out, a.ProcessNames...)
	}
	return out
}

// runnerMarkers lists the command line markers that identify a runner under an
// interpreter (vLLM under python).
func runnerMarkers(c *catalog.Catalog) []string {
	var out []string
	for _, a := range runners(c) {
		out = append(out, a.CmdlineMarkers...)
	}
	return out
}

// runnerPorts lists the default ports of the runners, sorted and without
// repeats.
func runnerPorts(c *catalog.Catalog) []int {
	seen := map[int]bool{}
	var out []int
	for _, a := range runners(c) {
		for _, p := range a.Runner.Ports {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Ints(out)
	return out
}

// runnerEnvForms lists the command line text of each runner's bind variable
// set to a wildcard address: OLLAMA_HOST=0.0.0.0, with the value in double
// quotes too.
func runnerEnvForms(c *catalog.Catalog) []string {
	var out []string
	for _, a := range runners(c) {
		for _, e := range a.Runner.BindEnv {
			for _, w := range wildcards {
				out = append(out, e+"="+w, e+`="`+w)
			}
		}
	}
	return out
}

// runnerFlagForms lists the command line text of each runner's bind flag
// given a wildcard address: --host 0.0.0.0 and --host=0.0.0.0.
func runnerFlagForms(c *catalog.Catalog) []string {
	seen := map[string]bool{}
	var out []string
	for _, a := range runners(c) {
		for _, f := range a.Runner.BindFlags {
			for _, w := range wildcards {
				for _, form := range []string{f + " " + w, f + "=" + w} {
					if !seen[form] {
						seen[form] = true
						out = append(out, form)
					}
				}
			}
		}
	}
	return out
}

// runnerImages lists the image forms of the runners for the Sigma rule, which
// lists the Windows and the Unix forms and so has no product.
func runnerImages(c *catalog.Catalog) []string {
	var out []string
	for _, n := range runnerNames(c) {
		if strings.HasSuffix(strings.ToLower(n), ".exe") {
			out = append(out, `\`+n)
		} else {
			out = append(out, "/"+n)
		}
	}
	return out
}

// runnerInterpreterImages lists the image forms of the interpreters, both kinds.
func runnerInterpreterImages(c *catalog.Catalog) []string {
	var out []string
	for _, n := range c.Interpreters {
		if strings.HasSuffix(strings.ToLower(n), ".exe") {
			out = append(out, `\`+n)
		} else {
			out = append(out, "/"+n)
		}
	}
	return out
}

func kqlInts(name string, items []int) []string {
	parts := make([]string, len(items))
	for i, it := range items {
		parts[i] = strconv.Itoa(it)
	}
	return []string{"let " + name + " = dynamic([" + strings.Join(parts, ", ") + "]);"}
}

// osqueryRunners matches the generated condition of the runner query of the
// osquery pack.
var osqueryRunners = regexp.MustCompile(`/\* GENERATED BEGIN runners \*/.*?/\* GENERATED END runners \*/`)

// rewriteOsqueryRunners rewrites the runner condition of the
// agent_tag_runner_listeners query: listening sockets on a non-loopback
// address of a process that is a runner by name or by a marker on its command
// line, or that listens on a runner's default port.
func rewriteOsqueryRunners(text string, c *catalog.Catalog) (string, error) {
	q := func(items []string) string {
		s := make([]string, len(items))
		for i, it := range items {
			s[i] = "'" + strings.ToLower(it) + "'"
		}
		return strings.Join(s, ", ")
	}
	var likes []string
	for _, m := range runnerMarkers(c) {
		likes = append(likes, "p.cmdline LIKE '%"+strings.ReplaceAll(m, "/", "_")+"%'")
	}
	var ports []string
	for _, p := range runnerPorts(c) {
		ports = append(ports, strconv.Itoa(p))
	}
	cond := "(lower(p.name) IN (" + q(runnerNames(c)) + ")"
	if len(likes) > 0 {
		cond += " OR (lower(p.name) IN (" + q(c.Interpreters) + ") AND (" + strings.Join(likes, " OR ") + "))"
	}
	cond += " OR lp.port IN (" + strings.Join(ports, ", ") + "))"
	body := "/* GENERATED BEGIN runners */ " + cond + " /* GENERATED END runners */"
	if !osqueryRunners.MatchString(text) {
		return "", errors.New("the agent_tag_runner_listeners query has no GENERATED BEGIN runners marker")
	}
	return osqueryRunners.ReplaceAllLiteralString(text, body), nil
}
