package main

import (
	"bufio"
	_ "embed"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// iframeWorkerShim is the one file of the site that is not generated: the shim that lets the search
// of an offline site, opened from a folder (file://), run its worker. The generator would fetch it
// from unpkg.com on every page view, which is exactly what an offline site must not do. It is
// iframe-worker 1.0.4 by Martin Donath (MIT, iframe-worker.LICENSE), shim/index.js of the npm package
// whose tarball has the SHA-256 e8c5d12d87829c503afba01d67772ea9f4aba5b7ae57a0c98e1917711030efbb,
// unchanged (docs/development.md#documentation-site says how to update it).
//
//go:embed iframe-worker-shim.js
var iframeWorkerShim []byte

// stager holds what one run of "stage" decides: which repository files become pages of the site,
// which assets they pull in, and where each lands.
type stager struct {
	root    string
	out     string // generator input: out/zensical.toml and out/docs
	repoURL string // https://github.com/<owner>/<repo>
	pages   []string
	isPage  map[string]bool   // repository path of every Markdown page of the site
	assets  map[string]string // repository path of a copied file -> its path in the site
	man     []manPage
	errs    []string
}

func runStage(out string) error {
	root, err := findRoot()
	if err != nil {
		return err
	}
	if out == "" {
		out = filepath.Join(root, "dist", "docsite")
	}
	s := &stager{root: root, out: out, isPage: map[string]bool{}, assets: map[string]string{}}
	if s.repoURL, err = repoURL(root); err != nil {
		return err
	}
	if err := s.collect(); err != nil {
		return err
	}
	if s.man, err = readManPages(filepath.Join(root, "docs", "man")); err != nil {
		return err
	}
	docs := filepath.Join(out, "docs")
	if err := os.RemoveAll(docs); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(out, "site")); err != nil {
		return err
	}
	for _, p := range s.pages {
		if err := s.writePage(p); err != nil {
			return err
		}
	}
	if err := os.MkdirAll(filepath.Join(docs, "js"), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(docs, "js", "iframe-worker-shim.js"), iframeWorkerShim, 0o600); err != nil {
		return err
	}
	if err := s.writeMan(docs); err != nil {
		return err
	}
	for repo, site := range s.assets {
		if err := copyFile(filepath.Join(root, filepath.FromSlash(repo)), filepath.Join(docs, filepath.FromSlash(site))); err != nil {
			return err
		}
	}
	nav, err := s.buildNav()
	if err != nil {
		return err
	}
	if err := s.writeConfig(nav); err != nil {
		return err
	}
	if len(s.errs) > 0 {
		sort.Strings(s.errs)
		for _, e := range s.errs {
			fmt.Fprintln(os.Stderr, "docsite:", e)
		}
		return fmt.Errorf("%d problems", len(s.errs))
	}
	fmt.Printf("docsite: staged %d pages, %d manual pages and %d assets in %s\n", len(s.pages), len(s.man), len(s.assets), out)
	return nil
}

// repoURL derives the GitHub URL of the repository from the module path in go.mod.
func repoURL(root string) (string, error) {
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return "", err
	}
	line, _, _ := strings.Cut(string(data), "\n")
	mod := strings.TrimSpace(strings.TrimPrefix(line, "module"))
	if !strings.HasPrefix(mod, "github.com/") {
		return "", fmt.Errorf("module path %q is not a github.com path", mod)
	}
	return "https://" + mod, nil
}

// collect finds the pages: every Markdown file of docs/, and every Markdown file of the repository
// that a page of docs/ links to (README, CONTRIBUTING, the READMEs of rules/, examples/, ...).
func (s *stager) collect() error {
	var queue []string
	add := func(p string) {
		if !s.isPage[p] {
			s.isPage[p] = true
			s.pages = append(s.pages, p)
			queue = append(queue, p)
		}
	}
	err := filepath.WalkDir(filepath.Join(s.root, "docs"), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(p), ".md") {
			rel, err := filepath.Rel(s.root, p)
			if err != nil {
				return err
			}
			add(filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return err
	}
	for len(queue) > 0 {
		p := queue[0]
		queue = queue[1:]
		if !strings.HasPrefix(p, "docs/") {
			continue // a page from outside docs/ is included because docs/ links to it; its own links are not followed
		}
		data, err := os.ReadFile(filepath.Join(s.root, filepath.FromSlash(p)))
		if err != nil {
			return err
		}
		for _, l := range findLinks(string(data)) {
			target, _, external := splitDest(l.dest)
			if external {
				continue
			}
			r, ok := resolveRepoPath(p, target)
			if !ok || !strings.EqualFold(path.Ext(r), ".md") {
				continue
			}
			if s.pageWorthy(r) {
				add(r)
			}
		}
	}
	sort.Strings(s.pages)
	return nil
}

// pageWorthy says whether a Markdown file that docs/ links to becomes a page of the site. Test
// data, the GitHub templates and the README (HTML with badges that load from the network) stay on
// GitHub.
func (s *stager) pageWorthy(repo string) bool {
	if repo == "README.md" {
		return false // the repository's landing page, with badges that load from the network; docs/README.md is the home page
	}
	for _, seg := range strings.Split(repo, "/") {
		if seg == "testdata" || seg == ".github" {
			return false
		}
	}
	info, err := os.Stat(filepath.Join(s.root, filepath.FromSlash(repo)))
	return err == nil && !info.IsDir()
}

// sitePage is the path in the site source of a page: docs/ is the site root, docs/README.md is its
// home page, and pages from the rest of the repository live under repo/. A README.md of another
// directory is named after the directory (examples/README.md becomes repo/examples.md) because the
// generator would take a README.md for the index page of a navigation section.
func sitePage(repo string) string {
	switch {
	case repo == "docs/README.md":
		return "index.md"
	case strings.HasPrefix(repo, "docs/"):
		return strings.TrimPrefix(repo, "docs/")
	case path.Base(repo) == "README.md":
		return "repo/" + path.Dir(repo) + ".md"
	default:
		return "repo/" + repo
	}
}

// siteAsset is the path of a copied file: images and the files docs/ links to.
func siteAsset(repo string) string {
	if strings.HasPrefix(repo, "docs/") {
		return strings.TrimPrefix(repo, "docs/")
	}
	return "repo/" + repo
}

func isImage(p string) bool {
	switch strings.ToLower(path.Ext(p)) {
	case ".png", ".gif", ".jpg", ".jpeg", ".svg", ".webp":
		return true
	}
	return false
}

func (s *stager) writePage(repo string) error {
	data, err := os.ReadFile(filepath.Join(s.root, filepath.FromSlash(repo)))
	if err != nil {
		return err
	}
	site := sitePage(repo)
	text := s.rewriteLinks(repo, site, string(data))
	text = fixTablePipes(pythonMarkdownLists(text))
	dst := filepath.Join(s.out, "docs", filepath.FromSlash(site))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	return os.WriteFile(dst, []byte(text), 0o600)
}

// rewriteLinks points the relative links of a page at the site: pages at their site path, images
// and the files of docs/ at their copy, man pages at their page, and everything else in the
// repository (source files, directories) at GitHub.
func (s *stager) rewriteLinks(repo, site, text string) string {
	var b strings.Builder
	last := 0
	for _, l := range findLinks(text) {
		b.WriteString(text[last:l.start])
		b.WriteString(s.mapDest(repo, site, l.dest))
		last = l.end
	}
	b.WriteString(text[last:])
	return b.String()
}

func (s *stager) mapDest(repo, site, dest string) string {
	target, suffix, external := splitDest(dest)
	if external {
		return dest
	}
	r, ok := resolveRepoPath(repo, target)
	if !ok {
		s.errs = append(s.errs, fmt.Sprintf("%s: link %q leaves the repository", repo, dest))
		return dest
	}
	info, err := os.Stat(filepath.Join(s.root, filepath.FromSlash(r)))
	if err != nil {
		s.errs = append(s.errs, fmt.Sprintf("%s: broken link %q", repo, dest))
		return dest
	}
	ext := strings.ToLower(path.Ext(r))
	switch {
	case info.IsDir() && r == "docs/man":
		return relSlash(site, "man/index.md") + suffix
	case info.IsDir():
		return s.github("tree", r) + suffix
	case ext == ".md" && s.isPage[r]:
		return relSlash(site, sitePage(r)) + suffix
	case ext == ".1" && path.Dir(r) == "docs/man":
		return relSlash(site, "man/"+strings.TrimSuffix(path.Base(r), ".1")+".md") + suffix
	case strings.HasPrefix(r, "docs/") || isImage(r):
		if ext == ".cast" {
			return s.github("blob", r) + suffix // asciinema recordings are only useful with their player
		}
		s.assets[r] = siteAsset(r)
		return relSlash(site, siteAsset(r)) + suffix
	default:
		return s.github("blob", r) + suffix
	}
}

func (s *stager) github(kind, repo string) string {
	return s.repoURL + "/" + kind + "/main/" + repo
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, in); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// pageTitle is the first level-1 heading of a page, or its file name.
func (s *stager) pageTitle(repo string) string {
	f, err := os.Open(filepath.Join(s.root, filepath.FromSlash(repo)))
	if err != nil {
		return repo
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	inFence := false
	for sc.Scan() {
		line := sc.Text()
		if fenceRe.MatchString(line) {
			inFence = !inFence
			continue
		}
		if !inFence && strings.HasPrefix(line, "# ") {
			return plainText(strings.TrimSpace(line[2:]))
		}
	}
	return strings.TrimSuffix(path.Base(repo), path.Ext(repo))
}

// plainText strips the Markdown emphasis, code and link syntax of a heading or link label.
func plainText(s string) string {
	s = labelRe.ReplaceAllString(s, "$1")
	return strings.NewReplacer("`", "", "*", "", `\|`, "|").Replace(s)
}

var labelRe = regexp.MustCompile(`!?\[([^\]]*)\]\([^)]*\)`)
