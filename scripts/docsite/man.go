package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// The manual pages of docs/man are written by 'agent-tag man' in a small subset of roff: .TH, .SH,
// .PP, .TP, .B, .I, .BR, .nf/.fi, .RS/.RE and the \fB \fI \fR fonts. The site shows them as Markdown
// pages; this is the whole converter, and it fails on a macro it does not know rather than guess.

type manPage struct {
	name string // agent-tag-allow
	desc string // the line after the dash in NAME
	md   string
}

var manRefRe = regexp.MustCompile(`agent-tag(?:-[a-z0-9]+)*\(1\)`)

func readManPages(dir string) ([]manPage, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.1"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	known := map[string]bool{}
	for _, f := range files {
		known[strings.TrimSuffix(filepath.Base(f), ".1")] = true
	}
	var pages []manPage
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(filepath.Base(f), ".1")
		md, desc, err := roffToMarkdown(string(data), known)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		pages = append(pages, manPage{name: name, desc: desc, md: md})
	}
	// agent-tag(1) first, then the commands in name order.
	sort.SliceStable(pages, func(i, j int) bool { return pages[i].name == "agent-tag" && pages[j].name != "agent-tag" })
	return pages, nil
}

func (s *stager) writeMan(docs string) error {
	dir := filepath.Join(docs, "man")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	var idx strings.Builder
	idx.WriteString("# Manual pages\n\n")
	fmt.Fprintf(&idx, "The %d manual pages of `agent-tag`, one per command, generated from the same command table and flag sets as `agent-tag help`. ", len(s.man))
	idx.WriteString("They are the files of [`docs/man`](" + s.github("tree", "docs/man") + "); `agent-tag man --out <dir>` writes them, and the distribution packages install them for `man agent-tag-<command>`. ")
	idx.WriteString("The commands and flags in one page are in the [CLI reference](../reference/cli.md).\n\n")
	idx.WriteString("| Page | What it does |\n| --- | --- |\n")
	for _, p := range s.man {
		fmt.Fprintf(&idx, "| [%s(1)](%s.md) | %s |\n", p.name, p.name, strings.ReplaceAll(mdEscape(p.desc), "|", `\|`))
		if err := os.WriteFile(filepath.Join(dir, p.name+".md"), []byte(p.md), 0o600); err != nil {
			return err
		}
	}
	return os.WriteFile(filepath.Join(dir, "index.md"), []byte(idx.String()), 0o600)
}

type seg struct {
	text string
	font byte // 'R', 'B' or 'I'
}

// fonts splits roff text into runs of one font and removes the roff escapes.
func fonts(s string) []seg {
	var segs []seg
	font := byte('R')
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			segs = append(segs, seg{cur.String(), font})
			cur.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			cur.WriteByte(c)
			continue
		}
		i++
		switch s[i] {
		case 'f':
			if i+1 < len(s) {
				i++
				flush()
				switch s[i] {
				case 'B', 'I':
					font = s[i]
				default: // R, P
					font = 'R'
				}
			}
		case '-':
			cur.WriteByte('-')
		case 'e':
			cur.WriteByte('\\')
		case '&':
		case ' ':
			cur.WriteByte(' ')
		default:
			cur.WriteByte('\\')
			cur.WriteByte(s[i])
		}
	}
	flush()
	return segs
}

// plain is roff text without fonts, for code blocks and titles.
func plain(s string) string {
	var b strings.Builder
	for _, sg := range fonts(s) {
		b.WriteString(sg.text)
	}
	return b.String()
}

// mdEscape escapes text so that Python-Markdown shows it as it is.
var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", "&lt;", ">", "&gt;",
)

func mdEscape(s string) string { return mdEscaper.Replace(s) }

// inline renders roff text as Markdown: fonts as emphasis, references to other manual pages as
// links, everything else escaped.
func inline(s string, known map[string]bool) string {
	var b strings.Builder
	for _, sg := range fonts(s) {
		text := linkRefs(sg.text, known)
		if sg.font == 'R' || strings.TrimSpace(sg.text) == "" {
			b.WriteString(text)
			continue
		}
		mark := "**"
		if sg.font == 'I' {
			mark = "*"
		}
		lead := text[:len(text)-len(strings.TrimLeft(text, " "))]
		trail := text[len(strings.TrimRight(text, " ")):]
		b.WriteString(lead + mark + strings.TrimSpace(text) + mark + trail)
	}
	return b.String()
}

// linkRefs escapes the text and links "agent-tag-verify(1)" to its page.
func linkRefs(s string, known map[string]bool) string {
	var b strings.Builder
	last := 0
	for _, m := range manRefRe.FindAllStringIndex(s, -1) {
		name := strings.TrimSuffix(s[m[0]:m[1]], "(1)")
		if !known[name] {
			continue
		}
		b.WriteString(mdEscape(s[last:m[0]]))
		b.WriteString("[" + mdEscape(name) + "(1)](" + name + ".md)")
		last = m[1]
	}
	b.WriteString(mdEscape(s[last:]))
	return b.String()
}

var startsLikeBlock = regexp.MustCompile(`^([-+*#>]|\d+[.)])`)

// paragraph guards a line of text against being read as a list, heading or quote.
func paragraph(lines []string) string {
	for i, l := range lines {
		if startsLikeBlock.MatchString(l) {
			lines[i] = `\` + l
		}
	}
	return strings.Join(lines, " ")
}

// macroArgs splits the arguments of a roff macro line; double quotes group words.
func macroArgs(rest string) []string {
	var args []string
	var cur strings.Builder
	quoted := false
	for _, r := range rest {
		switch {
		case r == '"':
			quoted = !quoted
		case r == ' ' && !quoted:
			if cur.Len() > 0 {
				args = append(args, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

// roffToMarkdown converts one manual page; it returns the Markdown and the description in NAME.
func roffToMarkdown(src string, known map[string]bool) (md, desc string, err error) {
	var out strings.Builder
	var para []string // lines of the paragraph being collected
	var section string
	var synopsis []string

	// A tagged paragraph (.TP) is a definition: the tag, then the text up to the next macro.
	var term string
	var def []string
	inDef := false

	flush := func() {
		switch {
		case inDef:
			out.WriteString(term + "\n:   " + paragraph(def) + "\n\n")
			inDef, term, def = false, "", nil
		case len(para) > 0:
			out.WriteString(paragraph(para) + "\n\n")
			para = nil
		}
	}
	add := func(line string) {
		if inDef && term != "" {
			def = append(def, line)
		} else if !inDef {
			para = append(para, line)
		}
	}
	lines := strings.Split(strings.TrimRight(src, "\n"), "\n")
	title := ""
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if !strings.HasPrefix(line, ".") {
			switch {
			case section == "NAME":
				title, desc, _ = strings.Cut(plain(line), " - ")
				add(inline(line, known))
			case section == "SYNOPSIS":
				synopsis = append(synopsis, plain(line))
			case inDef && term == "":
				term = inline(line, known)
			default:
				add(inline(line, known))
			}
			continue
		}
		macro, rest, _ := strings.Cut(line, " ")
		switch macro {
		case ".TH", ".RS", ".RE":
		case ".SH":
			flush()
			if section == "SYNOPSIS" {
				out.WriteString("```text\n" + strings.Join(synopsis, " ") + "\n```\n\n")
				synopsis = nil
			}
			section = strings.Trim(rest, `"`)
			fmt.Fprintf(&out, "## %s\n\n", strings.ToUpper(section[:1])+strings.ToLower(section[1:]))
		case ".PP":
			flush()
		case ".TP":
			flush()
			inDef = true
		case ".B", ".I":
			text := rest
			if len(macroArgs(rest)) > 0 && strings.HasPrefix(rest, `"`) {
				text = strings.Join(macroArgs(rest), " ")
			}
			f := `\fB`
			if macro == ".I" {
				f = `\fI`
			}
			switch {
			case section == "SYNOPSIS":
				synopsis = append(synopsis, plain(text))
			case inDef && term == "":
				term = inline(f+text+`\fR`, known)
			default:
				add(inline(f+text+`\fR`, known))
			}
		case ".BR":
			args := macroArgs(rest)
			var b strings.Builder
			for _, a := range args {
				if m := regexp.MustCompile(`^\((\d)\)(.*)$`).FindStringSubmatch(a); m != nil && b.Len() > 0 {
					b.WriteString(`(` + m[1] + `)` + m[2])
					continue
				}
				b.WriteString(a + " ")
			}
			text := strings.ReplaceAll(strings.TrimSpace(b.String()), " (", "(")
			if section == "SYNOPSIS" {
				synopsis = append(synopsis, plain(text))
				break
			}
			add(inline(text, known))
		case ".nf":
			flush()
			var code []string
			for i++; i < len(lines) && lines[i] != ".fi"; i++ {
				if lines[i] == ".RS" || lines[i] == ".RE" {
					continue
				}
				code = append(code, plain(lines[i]))
			}
			if section == "NAME" || strings.Contains(strings.Join(code, "\n"), "```") {
				return "", "", fmt.Errorf("unsupported .nf block in %s", section)
			}
			out.WriteString("```text\n" + strings.Join(code, "\n") + "\n```\n\n")
		case ".fi":
		default:
			return "", "", fmt.Errorf("unsupported roff macro %q", macro)
		}
	}
	flush()
	if title == "" {
		return "", "", errors.New("no NAME section")
	}
	if desc == "" {
		return "", "", errors.New("no description in NAME")
	}
	return "# " + strings.TrimSpace(title) + "(1)\n\n" + out.String(), strings.TrimSpace(desc), nil
}
