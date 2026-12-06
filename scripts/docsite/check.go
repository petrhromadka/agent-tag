package main

import (
	"encoding/json"
	"fmt"
	"html"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// "check" opens the HTML the generator wrote and fails on what would make the site unusable as an
// artifact that is unpacked and opened from a folder, without a server and without a network:
//
//   - a link, image, script or stylesheet that does not resolve to a file of the site, or whose
//     #fragment is not an id of the target page;
//   - an address that starts with "/" (it means the root of the disk when opened from a folder);
//   - a script, stylesheet, image or frame that is loaded from the network (links to web pages are
//     fine, nothing is fetched for them);
//   - a page of the source without its HTML page, a page without an entry in the search index, or
//     a search index that points at a page or heading that is not there;
//   - the pieces of the search (index, worker, file:// shim) that are missing.
//
// It reads HTML with regular expressions, which is enough for the generator's output and keeps the
// tool free of dependencies.

var (
	tagRe    = regexp.MustCompile(`(?is)<(a|link|script|img|source|iframe|video|audio|object|embed)\b([^>]*)>`)
	attrRe   = regexp.MustCompile(`(?is)\b(href|src|data)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	idRe     = regexp.MustCompile(`(?is)\b(?:id|name)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	cssURLRe = regexp.MustCompile(`(?i)(?:url\(\s*|@import\s+)["']?(https?:)?//[^)"'\s]+`)
)

type htmlPage struct {
	ids  map[string]bool
	refs []htmlRef
}

type htmlRef struct {
	tag, attr, dest string
}

func runCheck(site string) error {
	if site == "" {
		root, err := findRoot()
		if err != nil {
			return err
		}
		site = filepath.Join(root, "dist", "docsite", "site")
	}
	site, err := filepath.Abs(site)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(site, "index.html")); err != nil {
		return fmt.Errorf("%s has no index.html: build the site first (scripts/build-docs.sh)", site)
	}
	c := &siteChecker{site: site, pages: map[string]*htmlPage{}}
	return c.run()
}

type siteChecker struct {
	site     string
	pages    map[string]*htmlPage // by slash-separated path below the site
	problems []string
	links    int
	external int
}

func (c *siteChecker) problem(format string, args ...any) {
	c.problems = append(c.problems, fmt.Sprintf(format, args...))
}

func (c *siteChecker) run() error {
	var htmlFiles, cssFiles []string
	err := filepath.WalkDir(c.site, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(c.site, p)
		if err != nil {
			return err
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".html":
			htmlFiles = append(htmlFiles, filepath.ToSlash(rel))
		case ".css":
			cssFiles = append(cssFiles, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return err
	}
	sort.Strings(htmlFiles)
	// 404.html is for a web server (its links start with "/"); scripts/build-docs.sh removes it.
	htmlFiles = slices.DeleteFunc(htmlFiles, func(f string) bool { return f == "404.html" })
	for _, f := range htmlFiles {
		data, err := os.ReadFile(filepath.Join(c.site, filepath.FromSlash(f)))
		if err != nil {
			return err
		}
		c.pages[f] = parseHTML(string(data))
	}
	for _, f := range htmlFiles {
		for _, r := range c.pages[f].refs {
			c.checkRef(f, r)
		}
	}
	for _, f := range cssFiles {
		data, err := os.ReadFile(filepath.Join(c.site, filepath.FromSlash(f)))
		if err != nil {
			return err
		}
		if m := cssURLRe.FindString(string(data)); m != "" {
			c.problem("%s: loads %q from the network", f, m)
		}
	}
	c.checkSources()
	items := c.checkSearch(htmlFiles)

	sort.Strings(c.problems)
	for _, p := range c.problems {
		fmt.Println(p)
	}
	if len(c.problems) > 0 {
		return fmt.Errorf("%d problems in %d pages (%d links checked)", len(c.problems), len(htmlFiles), c.links)
	}
	fmt.Printf("docsite: %d pages, %d links and anchors resolve (%d web links not followed), %d search entries, nothing loads from the network\n",
		len(htmlFiles), c.links, c.external, items)
	return nil
}

func parseHTML(text string) *htmlPage {
	p := &htmlPage{ids: map[string]bool{}}
	for _, m := range idRe.FindAllStringSubmatch(text, -1) {
		id := m[1]
		if id == "" {
			id = m[2]
		}
		p.ids[id] = true
	}
	for _, m := range tagRe.FindAllStringSubmatch(text, -1) {
		tag := strings.ToLower(m[1])
		for _, a := range attrRe.FindAllStringSubmatch(m[2], -1) {
			dest := a[2]
			if dest == "" {
				dest = a[3]
			}
			attr := strings.ToLower(a[1])
			if isReference(tag, attr) {
				p.refs = append(p.refs, htmlRef{tag, attr, dest})
			}
		}
	}
	return p
}

// isReference says whether the attribute of the tag points at another file.
func isReference(tag, attr string) bool {
	switch tag {
	case "a", "link":
		return attr == "href"
	case "object":
		return attr == "data"
	default:
		return attr == "src"
	}
}

// checkRef checks one reference of the page `from`.
func (c *siteChecker) checkRef(from string, r htmlRef) {
	dest := strings.TrimSpace(html.UnescapeString(r.dest))
	if dest == "" {
		return
	}
	resource := r.tag != "a"
	if u, err := url.Parse(dest); err == nil && (u.Scheme != "" || u.Host != "") {
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "": // "" with a host is a network-path reference ("//host/file")
			if resource {
				c.problem("%s: <%s %s=%q> loads from the network", from, r.tag, r.attr, dest)
			} else {
				c.external++
			}
		case "data":
		default: // mailto:, tel: and the like in a link are not followed; a resource must not use them
			if resource {
				c.problem("%s: <%s %s=%q> uses a scheme that is not a file of the site", from, r.tag, r.attr, dest)
			}
		}
		return
	}
	if strings.HasPrefix(dest, "/") {
		c.problem("%s: <%s %s=%q> starts with \"/\" and breaks when the site is opened from a folder", from, r.tag, r.attr, dest)
		return
	}
	c.links++
	target, frag, _ := strings.Cut(dest, "#")
	if i := strings.IndexByte(target, '?'); i >= 0 {
		target = target[:i]
	}
	if unesc, err := url.PathUnescape(target); err == nil {
		target = unesc
	}
	file := from
	if target != "" {
		file = path.Join(path.Dir(from), target)
	}
	if file == ".." || strings.HasPrefix(file, "../") {
		c.problem("%s: <%s %s=%q> leaves the site", from, r.tag, r.attr, dest)
		return
	}
	info, err := os.Stat(filepath.Join(c.site, filepath.FromSlash(file)))
	if err != nil {
		c.problem("%s: broken link %q (no %s)", from, dest, file)
		return
	}
	if info.IsDir() {
		file = path.Join(file, "index.html")
		if _, err := os.Stat(filepath.Join(c.site, filepath.FromSlash(file))); err != nil {
			c.problem("%s: broken link %q (a folder without index.html)", from, dest)
			return
		}
	}
	if frag == "" || frag == "top" {
		return
	}
	if unesc, err := url.PathUnescape(frag); err == nil {
		frag = unesc
	}
	page, ok := c.pages[file]
	if !ok {
		return // a fragment of a file that is not a page (an image, a text file): nothing to look up
	}
	if !page.ids[frag] {
		c.problem("%s: broken anchor %q (%s has no id %q)", from, dest, file, frag)
	}
}

// checkSources compares the Markdown the generator was given with the pages it wrote.
func (c *siteChecker) checkSources() {
	docs := filepath.Join(filepath.Dir(c.site), "docs")
	if _, err := os.Stat(docs); err != nil {
		return
	}
	err := filepath.WalkDir(docs, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.EqualFold(filepath.Ext(p), ".md") {
			return err
		}
		rel, err := filepath.Rel(docs, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		want := strings.TrimSuffix(rel, ".md") + ".html"
		if _, ok := c.pages[want]; !ok {
			c.problem("%s: no page %s in the site", rel, want)
		}
		return nil
	})
	if err != nil {
		c.problem("reading the sources: %v", err)
	}
}

// checkSearch checks the search index and the files the search needs to run from a folder. It
// returns the number of entries in the index.
func (c *siteChecker) checkSearch(htmlFiles []string) int {
	read := func(name string) ([]byte, bool) {
		data, err := os.ReadFile(filepath.Join(c.site, name))
		if err != nil || len(data) == 0 {
			c.problem("%s: missing or empty: the search does not work without it", name)
			return nil, false
		}
		return data, true
	}
	if js, ok := read("search.js"); ok && !strings.HasPrefix(string(js), "var __index = ") {
		c.problem("search.js: not the script form of the index that the offline search loads")
	}
	if matches, _ := filepath.Glob(filepath.Join(c.site, "assets", "javascripts", "workers", "search.*.js")); len(matches) == 0 {
		c.problem("assets/javascripts/workers: no search worker")
	}
	if home, ok := c.pages["index.html"]; ok {
		shim := false
		for _, r := range home.refs {
			if r.tag == "script" && strings.Contains(r.dest, "iframe-worker") && !strings.Contains(r.dest, "://") {
				shim = true
			}
		}
		if !shim {
			c.problem("index.html: no local iframe-worker shim, so the search needs the network from a folder")
		}
	}
	data, ok := read("search.json")
	if !ok {
		return 0
	}
	var idx struct {
		Items []struct {
			Location string `json:"location"`
			Title    string `json:"title"`
			Text     string `json:"text"`
		} `json:"items"`
	}
	if err := json.Unmarshal(data, &idx); err != nil {
		c.problem("search.json: %v", err)
		return 0
	}
	indexed := map[string]bool{}
	for _, it := range idx.Items {
		file, frag, _ := strings.Cut(it.Location, "#")
		indexed[file] = true
		page, ok := c.pages[file]
		switch {
		case !ok:
			c.problem("search.json: entry %q is not a page of the site", it.Location)
		case frag != "" && !page.ids[frag]:
			c.problem("search.json: entry %q: %s has no id %q", it.Location, file, frag)
		}
	}
	for _, f := range htmlFiles {
		if !indexed[f] {
			c.problem("%s: not in the search index", f)
		}
	}
	return len(idx.Items)
}
