package report

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/bom"
)

// maxBOMChanges caps the changes listed under one BOM; the rest is in the JSON
// the report was built from and in 'agent-tag bom verify'.
const maxBOMChanges = 25

// bomClass is the color class of a BOM state.
func bomClass(status string) string {
	switch status {
	case bom.StatusInvalid:
		return "g-invalid"
	case bom.StatusDrifted:
		return "g-untagged"
	case bom.StatusSkipped:
		return "g-other"
	}
	return "g-verified"
}

// changeClass is the color class of a change of one component.
func changeClass(change string) string {
	switch change {
	case "new":
		return "g-invalid"
	case "changed":
		return "g-untagged"
	}
	return "g-other"
}

// bomTitle names the agent a BOM is for.
func bomTitle(e bom.Entry) string {
	switch {
	case e.Agent != "" && e.Kind != "":
		return e.Agent + " (" + e.Kind + ")"
	case e.Agent != "":
		return e.Agent
	}
	return e.File
}

// bomCounts counts the entries of a summary by status.
func bomCounts(s *bom.Summary) (ok, drifted, invalid, skipped int) {
	for _, e := range s.Entries {
		switch e.Status {
		case bom.StatusOK:
			ok++
		case bom.StatusDrifted:
			drifted++
		case bom.StatusInvalid:
			invalid++
		default:
			skipped++
		}
	}
	return
}

func (r *Report) htmlBOMs(b *strings.Builder) {
	if len(r.BOMs) == 0 {
		return
	}
	b.WriteString("<section id=\"bom\" aria-labelledby=\"h-bom\">\n<h2 id=\"h-bom\">Agent BOM drift</h2>\n")
	b.WriteString("<p class=\"sub\">The signed bill of materials of each agent ('agent-tag bom'), listing its MCP servers, skills, hooks and rules files by hash, against the configuration read on the same machine.</p>\n")
	for _, in := range r.BOMs {
		if len(r.BOMs) > 1 {
			fmt.Fprintf(b, "<h3>%s</h3>\n", esc(baseName(in.Name)))
		}
		ok, drifted, invalid, skipped := bomCounts(&in.Summary)
		fmt.Fprintf(b, "<ul class=\"stats\"><li><span class=\"n\">%d</span><span class=\"l\">BOMs</span></li><li><span class=\"n\">%d</span><span class=\"l\">unchanged</span></li><li><span class=\"n\">%d</span><span class=\"l\">drifted</span></li><li><span class=\"n\">%d</span><span class=\"l\">not trusted</span></li>",
			len(in.Entries), ok, drifted, invalid)
		if skipped > 0 {
			fmt.Fprintf(b, "<li><span class=\"n\">%d</span><span class=\"l\">not compared</span></li>", skipped)
		}
		b.WriteString("</ul>\n")
		if in.Attention() == 0 && skipped == 0 {
			b.WriteString("<p class=\"empty-note\">No drift: every BOM still matches the configuration it was made for.</p>\n")
			continue
		}
		b.WriteString("<ul class=\"cards\">\n")
		n := 0
		for _, e := range in.Entries {
			if e.Status == bom.StatusOK {
				continue
			}
			if n == maxListed {
				fmt.Fprintf(b, "<li class=\"more\">and %d more: see the Markdown report or the JSON it was built from.</li>\n", len(in.Entries)-ok-maxListed)
				break
			}
			n++
			r.htmlBOMCard(b, e)
		}
		b.WriteString("</ul>\n")
	}
	b.WriteString("</section>\n")
}

func (r *Report) htmlBOMCard(b *strings.Builder, e bom.Entry) {
	cls := bomClass(e.Status)
	fmt.Fprintf(b, "<li class=\"card %s\">\n<div class=\"card-head\"><span class=\"badge %s\">%s</span><strong class=\"who\">%s</strong>", cls, cls, esc(e.Status), esc(bomTitle(e)))
	if e.Owner != "" {
		fmt.Fprintf(b, "<span class=\"where\">owner %s</span>", esc(e.Owner))
	}
	if e.Taken != "" {
		fmt.Fprintf(b, "<time datetime=\"%s\">made %s</time>", esc(e.Taken), esc(timeText(e.Taken)))
	}
	b.WriteString("</div>\n")
	if e.Detail != "" {
		fmt.Fprintf(b, "<p class=\"detail\">%s</p>\n", esc(e.Detail))
	}
	if len(e.Changes) > 0 {
		b.WriteString("<ul class=\"findings\">\n")
		for i, c := range e.Changes {
			if i == maxBOMChanges {
				fmt.Fprintf(b, "<li class=\"more\">and %d more: 'agent-tag bom verify' lists them all.</li>\n", len(e.Changes)-maxBOMChanges)
				break
			}
			fmt.Fprintf(b, "<li><span class=\"badge %s\">%s</span> %s %s</li>\n", changeClass(c.Change), esc(c.Change), esc(c.Label()), esc(c.Describe()))
		}
		b.WriteString("</ul>\n")
	}
	var facts []string
	add := func(k, v string, wide bool) {
		cls := ""
		if wide {
			cls = " class=\"wide\""
		}
		facts = append(facts, fmt.Sprintf("<div%s><dt>%s</dt><dd>%s</dd></div>", cls, esc(k), v))
	}
	if e.Model != "" {
		add("Model", esc(e.Model)+" <span class=\"dim\">(named by the owner)</span>", false)
	}
	if e.Components > 0 {
		add("Components", strconv.Itoa(e.Components), false)
	}
	if e.Device != "" {
		add("Made on", esc(e.Device), false)
	}
	if e.Digest != "" {
		add("BOM digest", "<code>"+esc(e.Digest)+"</code>", true)
	}
	if e.TagID != "" {
		add("Check", "<code>agent-tag bom verify "+esc(e.TagID)+"</code>", true)
	}
	if len(facts) > 0 {
		b.WriteString("<dl class=\"facts\">" + strings.Join(facts, "") + "</dl>\n")
	}
	for _, s := range e.Skipped {
		fmt.Fprintf(b, "<p class=\"detail dim\">Not compared: %s</p>\n", esc(s))
	}
	b.WriteString("</li>\n")
}

func (r *Report) mdBOMs(b *strings.Builder) {
	if len(r.BOMs) == 0 {
		return
	}
	b.WriteString("## Agent BOM drift\n\n")
	for _, in := range r.BOMs {
		if len(r.BOMs) > 1 {
			fmt.Fprintf(b, "### %s\n\n", mdText(baseName(in.Name)))
		}
		ok, drifted, invalid, skipped := bomCounts(&in.Summary)
		fmt.Fprintf(b, "%d agent BOM%s: %d unchanged, **%d drifted**, **%d not trusted**", len(in.Entries), plural(len(in.Entries), "", "s"), ok, drifted, invalid)
		if skipped > 0 {
			fmt.Fprintf(b, ", %d not compared", skipped)
		}
		b.WriteString(".\n\n")
		if in.Attention() == 0 && skipped == 0 {
			b.WriteString("No drift.\n\n")
			continue
		}
		b.WriteString("| Status | Agent | Owner | Model | Components | Made | Detail |\n| --- | --- | --- | --- | ---: | --- | --- |\n")
		n := 0
		for _, e := range in.Entries {
			if e.Status == bom.StatusOK {
				continue
			}
			if n == maxListed {
				fmt.Fprintf(b, "\nand %d more: see the JSON the report was built from.\n", len(in.Entries)-ok-maxListed)
				break
			}
			n++
			fmt.Fprintf(b, "| %s | %s | %s | %s | %d | %s | %s |\n", mdText(e.Status), mdText(bomTitle(e)), mdText(e.Owner), mdText(e.Model), e.Components, mdText(timeText(e.Taken)), mdText(e.Detail))
		}
		b.WriteString("\n")
		for _, e := range in.Entries {
			if len(e.Changes) == 0 {
				continue
			}
			fmt.Fprintf(b, "**%s** differs from its BOM:\n\n", mdText(bomTitle(e)))
			for i, c := range e.Changes {
				if i == maxBOMChanges {
					fmt.Fprintf(b, "- and %d more: `agent-tag bom verify %s` lists them all.\n", len(e.Changes)-maxBOMChanges, mdCode(e.TagID))
					break
				}
				fmt.Fprintf(b, "- %s: %s %s\n", mdText(c.Change), mdText(c.Label()), mdText(c.Describe()))
			}
			b.WriteString("\n")
		}
	}
}

// jsonBOM is the agent BOM state of one input.
type jsonBOM struct {
	Name string `json:"name"`
	bom.Summary
}

// bomActions adds the actions about BOMs that drifted or cannot be trusted.
func (r *Report) bomActions(add func(sev, count int, title, detail, command string)) {
	var drifted, invalid int
	first := ""
	for _, in := range r.BOMs {
		drifted += in.Drifted
		invalid += in.Invalid
		for _, e := range in.Entries {
			if first == "" && e.Status == bom.StatusDrifted {
				first = e.TagID
			}
		}
	}
	if invalid > 0 {
		add(2, invalid, fmt.Sprintf("%d agent BOM%s cannot be trusted", invalid, plural(invalid, "", "s")),
			"A BOM that is unreadable, signed by a key this machine does not trust or changed after it was signed says nothing about the agent. Find out who wrote it; sign a new one with the owner key if the old one is yours.",
			"agent-tag bom verify <tag id>")
	}
	if drifted > 0 {
		if first == "" {
			first = "<tag id>"
		}
		add(3, drifted, fmt.Sprintf("%d agent%s drifted from %s BOM", drifted, plural(drifted, "", "s"), plural(drifted, "its", "their")),
			"An MCP server, skill, hook or rules file of the agent is new, changed or gone since its bill of materials was signed. Read what changed under Agent BOM drift; if you made the change, sign a new BOM, otherwise undo it and find out how it got there.",
			"agent-tag bom verify "+first)
	}
}
