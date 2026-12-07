package report

import (
	"regexp"
	"sort"
	"strings"
)

// A report is meant to be sent around: to a ticket, a colleague, an auditor. The HTML and the Markdown name an
// input by its file name alone, so that they do not carry the directories of the machine that made them (a home
// directory holds a user name). The JSON form keeps the names as they were given, for whoever runs the pipeline.

// baseName is the last element of a path, written with / or \ whatever the system of the reader.
func baseName(path string) string {
	path = strings.TrimRight(path, `/\`)
	if i := strings.LastIndexAny(path, `/\`); i >= 0 {
		return path[i+1:]
	}
	return path
}

// absPath finds an absolute path in a sentence: a Unix path or a drive path of at least two elements, after a
// space or a quote or a bracket, so that "a/b" and "/api" are left alone.
var absPath = regexp.MustCompile(`(^|[\s("'=])((?:[A-Za-z]:[\\/]|/)(?:[^\s/\\:'")]+[/\\])+[^\s/\\:'")]+)`)

// hidePaths writes every absolute path of a sentence (an input problem: "cannot read /home/me/x.json: ...") as
// its base name.
func hidePaths(s string) string {
	return absPath.ReplaceAllStringFunc(s, func(m string) string {
		sub := absPath.FindStringSubmatch(m)
		return sub[1] + baseName(sub[2])
	})
}

// shown is a problem as the HTML and the Markdown say it: the paths of the inputs, as given (a relative one too)
// and any other absolute path, are file names.
func (r *Report) shown(problem string) string {
	problem = oneLine(problem)
	names := make([]string, 0, len(r.Sources)+len(r.Compared))
	for _, s := range r.Sources {
		names = append(names, s.Name)
	}
	names = append(names, r.Compared...)
	// The longest first, so that a name that holds another is not cut by it.
	sort.Slice(names, func(i, j int) bool { return len(names[i]) > len(names[j]) })
	for _, n := range names {
		if b := baseName(n); b != n && b != "" {
			problem = strings.ReplaceAll(problem, n, b)
		}
	}
	return hidePaths(problem)
}

// comparedNames is the earlier reports a comparison was made with, as file names.
func comparedNames(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = baseName(n)
	}
	return out
}
