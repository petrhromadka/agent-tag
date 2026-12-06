package main

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// The link syntax is the one scripts/linkcheck reads, so a link that passes there is rewritten here.
// An inline link is found by its "](destination)" alone, so that a label that continues over
// several lines is rewritten too.
var (
	fenceRe    = regexp.MustCompile("^ {0,3}(```+|~~~+)")
	codeSpanRe = regexp.MustCompile("`+[^`]*`+")
	inlineRe   = regexp.MustCompile(`\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)`)
	refDefRe   = regexp.MustCompile(`^ {0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)`)
	htmlRefRe  = regexp.MustCompile(`(?i)\b(?:href|src)\s*=\s*"([^"]*)"`)
)

// span is a link destination in a document: text[start:end] is the destination without the optional
// angle brackets.
type span struct {
	start, end int
	dest       string
}

// findLinks returns the link destinations of a Markdown document outside code, in document order.
func findLinks(text string) []span {
	var spans []span
	inFence := ""
	offset := 0
	for _, raw := range strings.SplitAfter(text, "\n") {
		line := strings.TrimRight(raw, "\r\n")
		base := offset
		offset += len(raw)
		if m := fenceRe.FindStringSubmatch(line); m != nil {
			marker := m[1]
			switch {
			case inFence == "":
				inFence = marker[:1]
			case strings.HasPrefix(marker, inFence):
				inFence = ""
			}
			continue
		}
		if inFence != "" {
			continue
		}
		code := codeSpanRe.FindAllStringIndex(line, -1)
		inCode := func(i int) bool {
			for _, r := range code {
				if i >= r[0] && i < r[1] {
					return true
				}
			}
			return false
		}
		add := func(re *regexp.Regexp) {
			for _, m := range re.FindAllStringSubmatchIndex(line, -1) {
				if inCode(m[0]) {
					continue
				}
				s, e := m[2], m[3]
				if e-s >= 2 && line[s] == '<' && line[e-1] == '>' {
					s, e = s+1, e-1
				}
				spans = append(spans, span{base + s, base + e, line[s:e]})
			}
		}
		add(inlineRe)
		add(refDefRe)
		add(htmlRefRe)
	}
	// The three regular expressions are applied one after the other per line; order the spans by
	// position so that a rewrite can walk them once.
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })
	return spans
}

// splitDest separates a destination into its path, query and fragment ("#..." with the "#").
// external is true for destinations that are not files of the repository: URLs with a scheme,
// network-path references and pure fragments.
func splitDest(dest string) (target, suffix string, external bool) {
	if dest == "" || strings.HasPrefix(dest, "#") || strings.HasPrefix(dest, "//") {
		return "", "", true
	}
	if i := strings.Index(dest, ":"); i > 0 && !strings.ContainsAny(dest[:i], "/#?") {
		return "", "", true
	}
	target = dest
	if i := strings.IndexAny(target, "?#"); i >= 0 {
		target, suffix = target[:i], target[i:]
	}
	return target, suffix, false
}

// resolveRepoPath resolves the destination of a link in the file `from` (a slash-separated path
// relative to the repository root) to a cleaned repository path.
func resolveRepoPath(from, target string) (string, bool) {
	var p string
	if strings.HasPrefix(target, "/") {
		p = path.Clean(strings.TrimPrefix(target, "/"))
	} else {
		p = path.Join(path.Dir(from), target)
	}
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", false
	}
	return p, true
}

// relSlash is the relative link from a site file to another one, both slash-separated paths below
// the site root.
func relSlash(fromFile, toFile string) string {
	from := strings.Split(path.Dir(fromFile), "/")
	if path.Dir(fromFile) == "." {
		from = nil
	}
	to := strings.Split(toFile, "/")
	i := 0
	for i < len(from) && i < len(to)-1 && from[i] == to[i] {
		i++
	}
	var parts []string
	for range from[i:] {
		parts = append(parts, "..")
	}
	parts = append(parts, to[i:]...)
	return strings.Join(parts, "/")
}
