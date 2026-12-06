// Command linkcheck checks the links of every Markdown file in the repository: relative links must
// point at a file or directory that exists (with the exact case, because GitHub serves from a
// case-sensitive file system) and "#fragment" links must name a heading of the target page, using
// GitHub's slug rules. It makes no network requests: http(s) and mailto links are not checked.
//
// Usage: go run ./scripts/linkcheck [root]
//
// root defaults to the repository root (the directory with go.mod above the working directory).
// The exit status is 1 when any link is broken.
package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

func main() {
	root, err := findRoot(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "linkcheck:", err)
		os.Exit(2)
	}
	files, err := markdownFiles(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "linkcheck:", err)
		os.Exit(2)
	}
	c := &checker{root: root, pages: map[string]*page{}}
	var problems []string
	links := 0
	for _, f := range files {
		p, err := c.load(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "linkcheck:", err)
			os.Exit(2)
		}
		for _, l := range p.links {
			links++
			if msg := c.check(f, l); msg != "" {
				problems = append(problems, fmt.Sprintf("%s:%d: %s", f, l.line, msg))
			}
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		fmt.Println(p)
	}
	if len(problems) > 0 {
		fmt.Printf("linkcheck: %d broken links in %d files (%d links checked)\n", len(problems), len(files), links)
		os.Exit(1)
	}
	fmt.Printf("linkcheck: %d links in %d Markdown files are fine\n", links, len(files))
}

func findRoot(args []string) (string, error) {
	if len(args) > 0 {
		return filepath.Abs(args[0])
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("no go.mod above the working directory; pass the repository root")
		}
		dir = parent
	}
}

// markdownFiles lists the .md files under root as slash-separated paths relative to it.
func markdownFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".trash", "node_modules", "dist": // dist: build output, among it the staged copy of the docs site
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(filepath.Ext(p), ".md") {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(files)
	return files, err
}

type link struct {
	dest string
	line int
}

type page struct {
	links   []link
	anchors map[string]bool
}

type checker struct {
	root  string
	pages map[string]*page
}

var (
	fence      = regexp.MustCompile("^ {0,3}(```+|~~~+)")
	codeSpan   = regexp.MustCompile("`+[^`]*`+")
	inlineLink = regexp.MustCompile(`!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+(?:"[^"]*"|'[^']*'))?\s*\)`)
	refDef     = regexp.MustCompile(`^ {0,3}\[[^\]]+\]:\s*(<[^>]*>|\S+)`)
	htmlRef    = regexp.MustCompile(`(?i)\b(?:href|src)\s*=\s*"([^"]*)"`)
	htmlID     = regexp.MustCompile(`(?i)\b(?:id|name)\s*=\s*"([^"]*)"`)
	heading    = regexp.MustCompile(`^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+)?[ \t]*$`)
	mdLink     = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
	htmlTag    = regexp.MustCompile(`<[^>]*>`)
	lineAnchor = regexp.MustCompile(`^L\d+(C\d+)?(-L\d+(C\d+)?)?$`)
)

// load parses a page once: its links and the anchors its headings define.
func (c *checker) load(rel string) (*page, error) {
	if p, ok := c.pages[rel]; ok {
		return p, nil
	}
	data, err := os.ReadFile(filepath.Join(c.root, filepath.FromSlash(rel)))
	if err != nil {
		return nil, err
	}
	p := &page{anchors: map[string]bool{}}
	seen := map[string]int{}
	inFence := ""
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimRight(raw, "\r")
		if m := fence.FindStringSubmatch(line); m != nil {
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
		if m := heading.FindStringSubmatch(line); m != nil {
			slug := slugify(m[2])
			n := seen[slug]
			seen[slug]++
			if n > 0 {
				slug = fmt.Sprintf("%s-%d", slug, n)
			}
			p.anchors[slug] = true
		}
		text := codeSpan.ReplaceAllString(line, "")
		for _, m := range htmlID.FindAllStringSubmatch(text, -1) {
			p.anchors[m[1]] = true
		}
		for _, m := range inlineLink.FindAllStringSubmatch(text, -1) {
			p.links = append(p.links, link{strings.Trim(m[1], "<>"), i + 1})
		}
		if m := refDef.FindStringSubmatch(text); m != nil {
			p.links = append(p.links, link{strings.Trim(m[1], "<>"), i + 1})
		}
		for _, m := range htmlRef.FindAllStringSubmatch(text, -1) {
			p.links = append(p.links, link{m[1], i + 1})
		}
	}
	c.pages[rel] = p
	return p, nil
}

// slugify turns heading text into the anchor GitHub generates for it.
func slugify(text string) string {
	text = mdLink.ReplaceAllString(text, "$1")
	text = htmlTag.ReplaceAllString(text, "")
	text = strings.NewReplacer("`", "", "*", "").Replace(text)
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(text)) {
		switch {
		case r == ' ' || r == '-':
			b.WriteByte('-')
		case r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// check returns the problem with a link of the page `from`, or "" when it is fine.
func (c *checker) check(from string, l link) string {
	dest := l.dest
	if dest == "" {
		return "empty link destination"
	}
	if i := strings.Index(dest, ":"); i > 0 && !strings.ContainsAny(dest[:i], "/#?") {
		return "" // a URL with a scheme (https:, mailto:, ...): not checked, no network
	}
	if strings.HasPrefix(dest, "//") {
		return ""
	}
	target, fragment, _ := strings.Cut(dest, "#")
	if i := strings.IndexByte(target, '?'); i >= 0 {
		target = target[:i]
	}
	var rel string
	switch {
	case target == "":
		rel = from
	case strings.HasPrefix(target, "/"):
		rel = path.Clean(strings.TrimPrefix(target, "/"))
	default:
		rel = path.Join(path.Dir(from), target)
	}
	if rel == ".." || strings.HasPrefix(rel, "../") {
		return fmt.Sprintf("link %q leaves the repository", dest)
	}
	info, err := c.statExact(rel)
	if err != nil {
		return fmt.Sprintf("broken link %q: %v", dest, err)
	}
	if fragment == "" {
		return ""
	}
	if info.IsDir() {
		return fmt.Sprintf("link %q: a directory has no anchors", dest)
	}
	if !strings.EqualFold(path.Ext(rel), ".md") {
		if lineAnchor.MatchString(fragment) {
			return ""
		}
		return fmt.Sprintf("link %q: anchors are only checked in Markdown files", dest)
	}
	p, err := c.load(rel)
	if err != nil {
		return fmt.Sprintf("broken link %q: %v", dest, err)
	}
	if !p.anchors[strings.ToLower(fragment)] && !p.anchors[fragment] {
		return fmt.Sprintf("broken anchor %q: %s has no heading with that anchor", dest, rel)
	}
	return ""
}

// statExact stats a slash-separated path under the root and requires every component to match the
// case on disk, so the check agrees with GitHub on case-insensitive file systems (macOS, Windows).
func (c *checker) statExact(rel string) (fs.FileInfo, error) {
	dir := c.root
	if rel != "." {
		for _, part := range strings.Split(rel, "/") {
			entries, err := os.ReadDir(dir)
			if err != nil {
				return nil, fmt.Errorf("no such file or directory: %s", rel)
			}
			found := false
			for _, e := range entries {
				if e.Name() == part {
					found = true
					break
				}
			}
			if !found {
				return nil, fmt.Errorf("no such file or directory: %s", rel)
			}
			dir = filepath.Join(dir, part)
		}
	}
	return os.Stat(dir)
}
