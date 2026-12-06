package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// writeConfig writes zensical.toml next to the staged docs. Everything that makes the site work
// from a folder on disk is set here: the offline plugin (search and navigation without a server),
// no web fonts, no repository widget that asks GitHub for its star count, and no analytics.
func (s *stager) writeConfig(nav []navSection) error {
	var b strings.Builder
	b.WriteString(configHead)
	writeNav(&b, nav)
	b.WriteString(configTail)
	// A link in the footer to the repository: a plain link, which fetches nothing (the repo_url
	// setting would show its stars and latest release by asking GitHub on every page view).
	fmt.Fprintf(&b, "\n[[project.extra.social]]\nicon = \"fontawesome/brands/github\"\nlink = %q\nname = \"agent-tag on GitHub\"\n", s.repoURL)
	return os.WriteFile(filepath.Join(s.out, "zensical.toml"), []byte(b.String()), 0o600)
}

const configHead = `# Written by scripts/docsite (go run ./scripts/docsite stage); do not edit.
# The navigation is docs/README.md; the rest of this file is the same for every build.

[project]
site_name = "agent-tag"
site_description = "Mark AI agents with a signed owner tag that EDR tools can see, and verify the claim."
docs_dir = "docs"
site_dir = "site"
copyright = "Apache-2.0 licensed. These pages are built from the documentation in the repository."

`

const configTail = `
[project.theme]
variant = "modern"
font = false
features = [
  "navigation.indexes",
  "navigation.top",
  "navigation.footer",
  "navigation.sections",
  "toc.follow",
  "search.highlight",
  "content.code.copy",
]

[[project.theme.palette]]
media = "(prefers-color-scheme)"
toggle.icon = "lucide/sun-moon"
toggle.name = "Switch to light mode"

[[project.theme.palette]]
media = "(prefers-color-scheme: light)"
scheme = "default"
toggle.icon = "lucide/sun"
toggle.name = "Switch to dark mode"

[[project.theme.palette]]
media = "(prefers-color-scheme: dark)"
scheme = "slate"
toggle.icon = "lucide/moon"
toggle.name = "Switch to system preference"

# The offline plugin makes the search work from a folder (file://). It needs the iframe-worker shim,
# which is vendored (scripts/docsite/iframe-worker-shim.js) instead of fetched from unpkg.com.
[project.plugins.offline]

[project.extra]
polyfills = ["js/iframe-worker-shim.js"]

# The extensions are listed here because naming any of them replaces the generator's defaults, and
# several of those change text that is plain on GitHub: pymdownx.smartsymbols turns "-->" and "(c)"
# into symbols, pymdownx.tilde makes "~5 s ... ~3 s" a subscript, pymdownx.arithmatex reads "$HOME"
# as math, pymdownx.keys and pymdownx.mark take "++" and "==". What stays is what GitHub renders
# the same way: tables, fenced code (also inside lists), autolinks and ~~strikethrough~~.
[project.markdown_extensions.tables]

[project.markdown_extensions.def_list]

[project.markdown_extensions.sane_lists]

[project.markdown_extensions.toc]
permalink = true
slugify.object = "pymdownx.slugs.slugify"
slugify.kwds.case = "lower"

[project.markdown_extensions."pymdownx.highlight"]
pygments_lang_class = true

[project.markdown_extensions."pymdownx.superfences"]

[project.markdown_extensions."pymdownx.magiclink"]

[project.markdown_extensions."pymdownx.tilde"]
subscript = false
`
