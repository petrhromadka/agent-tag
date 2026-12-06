package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// The navigation of the site is the index of the documentation, docs/README.md: its sections are
// the sections of the sidebar and the first link of each table row is a page. The other pages a
// row links to (the per-product connector pages under Connectors, for example) are nested under it.
// A page that no row links to is not lost: it is listed under "Also in the repository", and "stage" says so.

type navItem struct {
	title    string
	page     string // path in the site source
	children []*navItem
}

type navSection struct {
	title string
	items []*navItem
}

func (s *stager) buildNav() ([]navSection, error) {
	data, err := os.ReadFile(filepath.Join(s.root, "docs", "README.md"))
	if err != nil {
		return nil, err
	}
	inNav := map[string]bool{"index.md": true}
	var sections []navSection
	var cur *navSection
	inFence := false
	for _, line := range strings.Split(string(data), "\n") {
		if fenceRe.MatchString(line) {
			inFence = !inFence
		}
		if inFence {
			continue
		}
		if t, ok := strings.CutPrefix(line, "## "); ok {
			sections = append(sections, navSection{title: plainText(strings.TrimSpace(t))})
			cur = &sections[len(sections)-1]
			continue
		}
		if cur == nil || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := splitRow(line)
		if len(cells) < 2 {
			continue
		}
		first := s.rowLinks(cells[0], inNav)
		var rest []*navItem
		for _, c := range cells[1:] {
			rest = append(rest, s.rowLinks(c, inNav)...)
		}
		if len(first) == 0 {
			// The row's own link is not a page (a directory or a file on GitHub): its other links are the pages.
			cur.items = append(cur.items, rest...)
			continue
		}
		// Pages linked from the description nest under the first entry of the row.
		first[0].children = append(first[0].children, rest...)
		cur.items = append(cur.items, first...)
	}
	for i := range sections {
		if sections[i].title == "Reference" {
			sections[i].items = append(sections[i].items, &navItem{title: "Manual pages", page: "man/index.md"})
		}
	}
	// Sections without a page (the table of how the docs are organized) are dropped.
	var keep []navSection
	for _, sec := range sections {
		if len(sec.items) > 0 {
			keep = append(keep, sec)
		}
	}
	// Pages no row links to.
	var more []*navItem
	for _, p := range s.pages {
		site := sitePage(p)
		if !inNav[site] {
			more = append(more, &navItem{title: s.pageTitle(p), page: site})
			fmt.Fprintf(os.Stderr, "docsite: %s is not linked from docs/README.md; it is listed under Also in the repository\n", p)
		}
	}
	if len(more) > 0 {
		keep = append(keep, navSection{title: "Also in the repository", items: more})
	}
	return keep, nil
}

// splitRow splits a Markdown table row into cells; "\|" does not split.
func splitRow(line string) []string {
	line = strings.TrimSpace(line)
	line = strings.TrimPrefix(line, "|")
	line = strings.TrimSuffix(line, "|")
	var cells []string
	var cur strings.Builder
	for i := 0; i < len(line); i++ {
		switch {
		case line[i] == '\\' && i+1 < len(line) && line[i+1] == '|':
			cur.WriteString(`\|`)
			i++
		case line[i] == '|':
			cells = append(cells, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(line[i])
		}
	}
	return append(cells, cur.String())
}

var cellLinkRe = regexp.MustCompile(`\[((?:[^\[\]]|\[[^\]]*\])*)\]\(\s*(<[^>]*>|[^)\s]*)`)

// rowLinks returns the pages a table cell links to that are not in the navigation yet.
func (s *stager) rowLinks(cell string, inNav map[string]bool) []*navItem {
	var items []*navItem
	for _, m := range cellLinkRe.FindAllStringSubmatch(cell, -1) {
		dest := strings.Trim(m[2], "<>")
		target, _, external := splitDest(dest)
		if external {
			continue
		}
		r, ok := resolveRepoPath("docs/README.md", target)
		if !ok || !s.isPage[r] || path.Ext(r) != ".md" {
			continue
		}
		site := sitePage(r)
		if inNav[site] {
			continue
		}
		inNav[site] = true
		title := plainText(m[1])
		if strings.Contains(title, "/") || strings.Contains(title, ".md") {
			title = s.pageTitle(r) // "rules/README.md" is a link label, not a title
		}
		items = append(items, &navItem{title: title, page: site})
	}
	return items
}

// writeNav renders the navigation as the TOML array the generator reads.
func writeNav(b *strings.Builder, sections []navSection) {
	b.WriteString("nav = [\n")
	b.WriteString("  { \"Home\" = \"index.md\" },\n")
	for _, sec := range sections {
		fmt.Fprintf(b, "  { %s = [\n", strconv.Quote(sec.title))
		for _, it := range sec.items {
			writeItem(b, it, "    ")
		}
		b.WriteString("  ] },\n")
	}
	b.WriteString("]\n")
}

func writeItem(b *strings.Builder, it *navItem, indent string) {
	if len(it.children) == 0 {
		fmt.Fprintf(b, "%s{ %s = %s },\n", indent, strconv.Quote(it.title), strconv.Quote(it.page))
		return
	}
	fmt.Fprintf(b, "%s{ %s = [\n%s  %s,\n", indent, strconv.Quote(it.title), indent, strconv.Quote(it.page))
	for _, c := range it.children {
		writeItem(b, c, indent+"  ")
	}
	fmt.Fprintf(b, "%s] },\n", indent)
}
