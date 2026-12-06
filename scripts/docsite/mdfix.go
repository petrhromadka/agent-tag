package main

import (
	"regexp"
	"strings"
)

// The generator reads Markdown with Python-Markdown, GitHub reads it as CommonMark. The pages are
// written for GitHub and stay that way; the copies the site is built from are adjusted where the
// two disagree:
//
//   - A nested list or a second paragraph of a list item must be indented by a multiple of four
//     spaces (CommonMark: by the width of the item's marker, 2 or 3). pythonMarkdownLists re-indents
//     the lists, and the fenced code blocks inside them, to four spaces per level.
//   - A list that follows a paragraph needs a blank line before it (CommonMark: no).
//
//   - A "\|" inside a code span in a table cell is a "|" on GitHub; Python-Markdown keeps the
//     backslash. fixTablePipes writes such a span as <code> with the entity for the bar.
//
// Links, headings, tables and fenced code are otherwise the same in both and are left as they are.

var (
	listItemRe  = regexp.MustCompile(`^( *)([-*+]|\d{1,9}[.)])( +)(.*)$`)
	openFenceRe = regexp.MustCompile("^( *)(`{3,}|~{3,})")
)

type listItem struct {
	content   int // column of the item's text in the original
	newIndent int // column of the item's marker in the copy
}

func pythonMarkdownLists(text string) string {
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines)+8)
	var stack []listItem
	fence := "" // the opening fence marker while inside a fenced code block
	delta := 0  // the shift applied to the lines of that block
	prevBlank := true
	prevText := false // the previous line is paragraph text outside lists and code
	for _, line := range lines {
		if fence != "" {
			out = append(out, shiftLine(line, delta))
			if t := strings.TrimSpace(line); strings.HasPrefix(t, fence[:3]) && strings.Trim(t, fence[:1]) == "" {
				fence = ""
			}
			continue
		}
		if strings.TrimSpace(line) == "" {
			out = append(out, "")
			prevBlank, prevText = true, false
			continue
		}
		lead := len(line) - len(strings.TrimLeft(line, " "))
		trim := line[lead:]
		if strings.HasPrefix(trim, "\t") {
			out = append(out, line)
			prevBlank, prevText = false, false
			continue
		}
		if m := listItemRe.FindStringSubmatch(line); m != nil && (len(stack) > 0 || lead < 4) {
			for len(stack) > 0 && lead < stack[len(stack)-1].content {
				stack = stack[:len(stack)-1]
			}
			if len(stack) == 0 && prevText {
				out = append(out, "")
			}
			spaces := len(m[3])
			if spaces > 4 || m[4] == "" {
				spaces = 1
			}
			it := listItem{content: lead + len(m[2]) + spaces, newIndent: 4 * len(stack)}
			stack = append(stack, it)
			out = append(out, strings.Repeat(" ", it.newIndent)+m[2]+m[3]+m[4])
			prevBlank, prevText = false, false
			continue
		}
		// A heading or a fence at the margin ends the list even without a blank line before it.
		interrupts := lead < 4 && (strings.HasPrefix(trim, "#") || openFenceRe.MatchString(line))
		if len(stack) > 0 && (prevBlank || interrupts) {
			for len(stack) > 0 && lead < stack[len(stack)-1].content {
				stack = stack[:len(stack)-1]
			}
		}
		newLead := lead
		if len(stack) > 0 {
			top := stack[len(stack)-1]
			newLead = top.newIndent + 4 + max(0, lead-top.content)
		}
		if m := openFenceRe.FindStringSubmatch(line); m != nil {
			fence = m[2]
			delta = newLead - lead
		}
		out = append(out, strings.Repeat(" ", newLead)+trim)
		prevBlank = false
		prevText = len(stack) == 0 && fence == "" && !strings.ContainsAny(trim[:1], "#|>`<~[")
	}
	return strings.Join(out, "\n")
}

// shiftLine moves a line right by delta columns, or left when delta is negative and the line has
// that much indentation.
func shiftLine(line string, delta int) string {
	if line == "" {
		return line
	}
	if delta >= 0 {
		return strings.Repeat(" ", delta) + line
	}
	lead := len(line) - len(strings.TrimLeft(line, " "))
	return line[min(lead, -delta):]
}

// fixTablePipes rewrites the code spans of table rows that contain an escaped bar.
func fixTablePipes(text string) string {
	lines := strings.Split(text, "\n")
	inFence := false
	for i, line := range lines {
		if fenceRe.MatchString(line) {
			inFence = !inFence
			continue
		}
		if inFence || !strings.HasPrefix(strings.TrimSpace(line), "|") || !strings.Contains(line, `\|`) {
			continue
		}
		lines[i] = codeSpanRe.ReplaceAllStringFunc(line, func(span string) string {
			if !strings.Contains(span, `\|`) {
				return span
			}
			code := strings.Trim(span, "`")
			code = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `\|`, "&#124;").Replace(strings.TrimSpace(code))
			return "<code>" + code + "</code>"
		})
	}
	return strings.Join(lines, "\n")
}
