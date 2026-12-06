package dashboard

import (
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The page is built to be safe whatever the data says and to need nothing
// from the network: the Content-Security-Policy enforces that in a browser,
// these tests keep the source from ever needing an exception to it.

// webFiles returns every embedded file by name.
func webFiles(t *testing.T) map[string]string {
	t.Helper()
	sub, err := fs.Sub(webFS, "web")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	err = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(sub, p)
		out[p] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) < 10 {
		t.Fatalf("only %d embedded files", len(out))
	}
	return out
}

// code drops the lines that are only a comment, so that a comment may name
// what the code must not use.
func code(src string) string {
	var keep []string
	for _, l := range strings.Split(src, "\n") {
		if s := strings.TrimSpace(l); strings.HasPrefix(s, "//") || strings.HasPrefix(s, "*") || strings.HasPrefix(s, "/*") {
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, "\n")
}

func TestEveryEmbeddedFileIsServedAndListedInThePage(t *testing.T) {
	files := webFiles(t)
	h := newServer(t, Source{})
	index := files["index.html"]
	listed := map[string]bool{"index.html": true}
	for _, m := range regexp.MustCompile(`(?:src|href)="([^"]+)"`).FindAllStringSubmatch(index, -1) {
		u := m[1]
		if strings.HasPrefix(u, "#") {
			continue
		}
		if !strings.HasPrefix(u, "/") || strings.HasPrefix(u, "//") || strings.Contains(u, "?") {
			t.Errorf("index.html refers to %q: only same-origin paths are allowed", u)
			continue
		}
		name := strings.TrimPrefix(u, "/")
		listed[name] = true
		if _, ok := files[name]; !ok {
			t.Errorf("index.html refers to %q, which is not embedded", u)
		}
	}
	for name := range files {
		// A file the server would not serve (a path, a capital, an unknown
		// extension) is a file the page would silently lack.
		if !assetName.MatchString(name) {
			t.Errorf("embedded file %q does not match %v: the server will not serve it", name, assetName)
			continue
		}
		if w := get(t, h, "/"+name, bearer); w.Code != http.StatusOK {
			t.Errorf("GET /%s = %d", name, w.Code)
		} else if want := assetTypes[path.Ext(name)]; w.Header().Get("Content-Type") != want {
			t.Errorf("GET /%s Content-Type = %q, want %q", name, w.Header().Get("Content-Type"), want)
		}
		if !listed[name] {
			t.Errorf("embedded file %q is not used by index.html", name)
		}
	}
}

func TestPageSourceHasNoInlineCodeOrStyle(t *testing.T) {
	index := webFiles(t)["index.html"]
	for _, c := range []struct{ name, pattern string }{
		{"an inline script", `<script(?:\s[^>]*)?>\s*[^<\s]`},
		{"a script without src", `<script(?:\s+(?:defer|async|type="[^"]*"))*\s*>`},
		{"a style attribute", `(?i)\sstyle\s*=`},
		{"a style element", `(?i)<style[\s>]`},
		{"an event handler attribute", `(?i)\son[a-z]+\s*=`},
		{"a javascript: URL", `(?i)javascript:`},
		{"an iframe, object, embed, frame or form", `(?i)<(?:iframe|object|embed|frame|frameset|applet|form|base)[\s>/]`},
		{"a meta refresh or http-equiv", `(?i)<meta[^>]+(?:http-equiv|refresh)`},
		{"a link that is not a stylesheet or the icon", `<link\s+rel="(?:preload|prefetch|preconnect|dns-prefetch|modulepreload|manifest|alternate|import)"`},
		{"a link that opens another tab", `(?i)target\s*=`},
		{"an absolute URL", `(?i)(?:src|href|action|data|poster|srcset)\s*=\s*"(?:[a-z][a-z0-9+.-]*:|//)`},
		{"a data: or blob: URL", `(?i)(?:data|blob):`},
	} {
		if m := regexp.MustCompile(c.pattern).FindString(index); m != "" {
			t.Errorf("index.html has %s: %q", c.name, m)
		}
	}
	// Scripts load with defer, from the page's own origin, as plain scripts.
	for _, m := range regexp.MustCompile(`<script[^>]*>`).FindAllString(index, -1) {
		if !regexp.MustCompile(`^<script src="/[a-z][a-z0-9-]*\.js" defer>$`).MatchString(m) {
			t.Errorf("script tag %s: want <script src=\"/name.js\" defer>", m)
		}
	}
}

// frameworkLinkTargets are the addresses table.js may name: where an id of the threat frameworks is explained (MITRE
// ATLAS has one page per technique, mitigation and tactic; the OWASP lists are the sources of rules/frameworks.json).
// They are anchors, never requests: the page loads nothing from them and the CSP would not let it.
var frameworkLinkTargets = []string{
	"https://atlas.mitre.org/tactics/", "https://atlas.mitre.org/techniques/", "https://atlas.mitre.org/mitigations/",
	"https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/",
	"https://genai.owasp.org/llm-top-10/",
	"https://owasp.org/www-project-non-human-identities-top-10/2025/top-10-2025/",
}

func TestScriptsBuildPagesOnlyFromText(t *testing.T) {
	forbidden := []struct{ what, pattern string }{
		{"innerHTML", `\binnerHTML\b`},
		{"outerHTML", `\bouterHTML\b`},
		{"insertAdjacentHTML", `insertAdjacentHTML`},
		{"createContextualFragment", `createContextualFragment`},
		{"DOMParser", `DOMParser`},
		{"document.write", `document\s*\.\s*write(?:ln)?\b`},
		{"srcdoc", `\bsrcdoc\b`},
		{"eval", `\beval\s*\(`},
		{"new Function", `\bnew\s+Function\b`},
		{"Function constructor", `\bFunction\s*\(`},
		{"a string given to a timer", `\bset(?:Timeout|Interval)\s*\(\s*['"` + "`" + `]`},
		{"setAttribute of style", `setAttribute\s*\(\s*['"` + "`" + `]style['"` + "`" + `]`},
		{"setAttribute of an event handler", `setAttribute\s*\(\s*['"` + "`" + `]on`},
		{"setAttribute of src, href or srcdoc", `setAttribute\s*\(\s*['"` + "`" + `](?:src|href|srcdoc|action|formaction|xlink:href)['"` + "`" + `]`},
		{"an inline handler written as markup", `\bon(?:click|load|error|mouse[a-z]*|key[a-z]*|focus|blur|change|submit|input)\s*=\s*['"]`},
		{"a javascript: URL", `(?i)javascript:`},
		{"import()", `\bimport\s*\(`},
		{"importScripts", `importScripts`},
		{"a worker", `\bnew\s+(?:Shared)?Worker\b`},
		{"a socket or stream", `\bnew\s+(?:WebSocket|EventSource|WebTransport)\b`},
		{"XMLHttpRequest", `XMLHttpRequest`},
		{"sendBeacon", `sendBeacon`},
		{"window.open", `\bwindow\s*\.\s*open\b`},
		{"a script, style, iframe, link, object or embed element", `createElement(?:NS)?\s*\([^)]*['"` + "`" + `](?:script|style|iframe|link|object|embed|frame|base|meta)['"` + "`" + `]`},
		{"document.cookie", `document\s*\.\s*cookie`},
		{"web storage", `\b(?:sessionStorage|indexedDB)\b`},
		{"postMessage", `\bpostMessage\b`},
		{"a navigation", `\b(?:location|window\.location|document\.location)\s*(?:\.\s*(?:href|assign|replace)\s*(?:=|\()|=[^=])`},
	}
	for name, src := range webFiles(t) {
		if path.Ext(name) != ".js" {
			continue
		}
		body := code(src)
		// The one thing the page keeps in this browser is the row density of the log pages (core.js, DENSITY_KEY):
		// the string "comfortable" or "compact". Nothing else may touch local storage, and nothing may read it
		// back into the page as anything but that choice.
		for _, m := range regexp.MustCompile(`\blocalStorage\b[^;]*`).FindAllString(body, -1) {
			if name != "core.js" || !regexp.MustCompile(`^localStorage\.(?:getItem\(DENSITY_KEY\)|setItem\(DENSITY_KEY, b\.dataset\.density\))`).MatchString(m) {
				t.Errorf("%s uses web storage (%q): only core.js keeps the row density in it, under DENSITY_KEY", name, m)
			}
		}
		for _, f := range forbidden {
			if m := regexp.MustCompile(f.pattern).FindString(body); m != "" {
				t.Errorf("%s uses %s (%q): the page must be built from text nodes and classes", name, f.what, m)
			}
		}
		// Any network address in the code is the SVG namespace, or text
		// shown to the reader (a command line to copy).
		for _, l := range strings.Split(body, "\n") {
			for _, u := range regexp.MustCompile(`(?:https?|wss?|ftp):\/\/[^\s'"`+"`"+`\\]*|['"`+"`"+`]\/\/[a-z]`).FindAllString(l, -1) {
				if u == "http://www.w3.org/2000/svg" || strings.Contains(l, "agent-tag ") {
					continue
				}
				// The framework ids of the agent page are anchors a person follows (frameworkURL in table.js):
				// the pages that explain an id, and nothing else. They are not loaded by the page.
				if name == "table.js" && slices.Contains(frameworkLinkTargets, u) {
					continue
				}
				t.Errorf("%s names the address %q: nothing may be loaded from another origin", name, u)
			}
		}
		// Every request goes through api() to a same-origin endpoint.
		if name != "core.js" && regexp.MustCompile(`\bfetch\s*\(`).MatchString(body) {
			t.Errorf("%s calls fetch itself; requests go through AT.api", name)
		}
		for _, m := range regexp.MustCompile(`\bapi\(\s*['"`+"`"+`]([^'"`+"`"+`]*)`).FindAllStringSubmatch(body, -1) {
			if !strings.HasPrefix(m[1], "/api/") {
				t.Errorf("%s asks api() for %q, which is not an /api/ path", name, m[1])
			}
		}
	}
	if n := len(regexp.MustCompile(`\bfetch\s*\(`).FindAllString(code(webFiles(t)["core.js"]), -1)); n != 1 {
		t.Errorf("core.js calls fetch %d times, want exactly once, in api()", n)
	}
}

func TestStylesheetsLoadNothing(t *testing.T) {
	forbidden := []struct{ what, pattern string }{
		{"@import", `(?i)@import`},
		{"@font-face", `(?i)@font-face`},
		{"expression()", `(?i)expression\s*\(`},
		{"behavior", `(?i)(?:^|[{;\s])behavio(?:u)?r\s*:`},
		{"-moz-binding", `(?i)-moz-binding`},
		{"a javascript: URL", `(?i)javascript:`},
		{"markup", `<[a-z/!]`},
		{"an absolute address", `(?i)(?:https?|ftp|wss?):\/\/|[('"\s]\/\/[a-z]`},
		{"a data: or blob: URL (the policy allows neither)", `(?i)\b(?:data|blob):`},
		{"image-set or cross-fade", `(?i)\b(?:image-set|cross-fade|-webkit-image-set)\s*\(`},
	}
	urlRe := regexp.MustCompile(`(?i)url\(\s*(['"]?)([^)'"]*)['"]?\s*\)`)
	for name, src := range webFiles(t) {
		if path.Ext(name) != ".css" {
			continue
		}
		for _, f := range forbidden {
			if m := regexp.MustCompile(f.pattern).FindString(src); m != "" {
				t.Errorf("%s has %s (%q)", name, f.what, m)
			}
		}
		// url() is allowed to name this origin only: a fragment of the
		// document or an embedded file.
		for _, m := range urlRe.FindAllStringSubmatch(src, -1) {
			u := m[2]
			switch {
			case strings.HasPrefix(u, "#"):
			case strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") && assetName.MatchString(strings.TrimPrefix(u, "/")):
			default:
				t.Errorf("%s: url(%s) points beyond this origin's embedded files", name, u)
			}
		}
		if strings.Count(src, "{") != strings.Count(src, "}") {
			t.Errorf("%s: unbalanced braces", name)
		}
	}
}

func TestSVGIconIsPassive(t *testing.T) {
	svg := webFiles(t)["favicon.svg"]
	for _, bad := range []string{"<script", "<foreignObject", "<image", "<use", "<style", "<a ", "xlink:href", "href=", " on", "javascript:", "<!ENTITY", "<!DOCTYPE", "http://"} {
		// The namespace declaration is the one address allowed.
		s := strings.ReplaceAll(svg, `xmlns="http://www.w3.org/2000/svg"`, "")
		if strings.Contains(s, bad) {
			t.Errorf("favicon.svg contains %q: an icon must not run or load anything", bad)
		}
	}
}

// A box of preformatted text ("white-space: pre") does not wrap, so in a flex or grid item it makes the item
// as wide as its longest line and widens the page: it must scroll or clip itself. A command is shown with
// the one component made for it (cmdBlock, the .cmd box of app.css), which wraps.
// The browser check of e2e/dashboard_layout_test.go loads every page in a real Chrome to see the rest.
func TestPreformattedTextScrollsAndCommandsHaveOneComponent(t *testing.T) {
	files := webFiles(t)
	rule := regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	comment := regexp.MustCompile(`(?s)/\*.*?\*/`)
	pre := regexp.MustCompile(`white-space:\s*pre\s*(;|$)`)
	for name, src := range files {
		if strings.HasSuffix(name, ".css") {
			for _, m := range rule.FindAllStringSubmatch(comment.ReplaceAllString(src, ""), -1) {
				if pre.MatchString(m[2]) && !strings.Contains(m[2], "overflow") {
					t.Errorf("%s: %q has white-space: pre and no overflow: it will widen a flex or grid parent (use pre-wrap, or overflow: auto)", name, strings.TrimSpace(m[1]))
				}
			}
		}
		if strings.HasSuffix(name, ".js") && name != "core.js" && regexp.MustCompile(`class:\s*'(ov-cmd|ap-cmd|cmd)'`).MatchString(src) {
			t.Errorf("%s builds a command box of its own: use AT.cmdBlock", name)
		}
	}
	if !strings.Contains(files["core.js"], "function cmdBlock(") || !strings.Contains(files["app.css"], ".cmd {") {
		t.Error("the shared command block (cmdBlock in core.js, .cmd in app.css) is missing")
	}
}
