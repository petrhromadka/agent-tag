package tui

import (
	"strconv"
	"strings"
)

// activitySummary describes the Activity tab on the line under the title: how
// many tool calls were recorded, how many failed or were refused, and where
// the records came from. It returns where the left side ends and the dim
// text for the right side.
func (p *painter) activitySummary() (leftEnd int, info []string) {
	m := p.m
	calls, failed, denied, prompts, hook, otel := m.activityCounts()
	ls := &m.lists[listActivity]
	x := 1
	x = p.put(x, 1, plural(calls, "tool call", "tool calls"), p.th.Normal) + 3
	if failed > 0 {
		x = p.put(x, 1, strconv.Itoa(failed)+" failed", p.th.Class[ClassInvalid]) + 3
	}
	if denied > 0 {
		x = p.put(x, 1, strconv.Itoa(denied)+" refused", p.th.Warn) + 3
	}
	if n := m.wouldDenyCount(); n > 0 {
		x = p.put(x, 1, strconv.Itoa(n)+" would be refused", p.th.Warn) + 3
	}
	if n := m.secretCount(); n > 0 {
		x = p.put(x, 1, strconv.Itoa(n)+" secret access", p.th.Warn) + 3
	}
	if prompts > 0 {
		x = p.put(x, 1, plural(prompts, "prompt", "prompts"), p.th.Dim) + 3
	}
	leftEnd = x
	var from []string
	if hook > 0 {
		from = append(from, "hook "+strconv.Itoa(hook))
	}
	if otel > 0 {
		from = append(from, "otel "+strconv.Itoa(otel))
	}
	if len(from) > 0 {
		info = append(info, strings.Join(from, p.sep()))
	}
	if g := actGroups[ls.filter]; g != "all" {
		info = append(info, "filter: "+g)
	}
	if ls.query != "" {
		info = append(info, "search: "+strconv.Quote(Sanitize(ls.query)))
	}
	if n := len(m.data.ActivityFiles); n > 0 {
		info = append(info, plural(n, "file", "files"))
	}
	return leftEnd, info
}

// resultStyle is how a RESULT word is drawn.
func (p *painter) resultStyle(word string) Style {
	switch word {
	case "error", "denied":
		return p.th.Badge[ClassInvalid]
	case "undecided", "would deny":
		return p.th.Warn
	case "ok":
		return p.th.Normal
	}
	return p.th.Dim
}

// activityList draws the Activity tab: the tool calls the agents' hooks and
// OpenTelemetry exports recorded, newest first.
func (p *painter) activityList(y0, listH int) {
	m := p.m
	rows := m.actRows()
	ls := &m.lists[listActivity]
	if listH <= 0 {
		return
	}
	n := p.listRows(listH)
	ls.scrollTo(n)
	cols := []colSpec{
		{title: "TIME", fixed: 11},
		{title: "SRC", fixed: 5},
		{title: "AGENT", flex: true, min: 8},
		{title: "TOOL", flex: true, min: 8},
		{title: "CLASS", fixed: 6},
		{title: "WHAT", flex: true, min: 10},
		{title: "RESULT", fixed: 10},
		{title: "TOOK", fixed: 6, right: true},
	}
	for _, c := range rows {
		a := c.first()
		cols[2].need = max(cols[2].need, Width(Sanitize(m.agentLabel(a))))
		cols[3].need = max(cols[3].need, Width(Sanitize(a.Tool)))
		cols[5].need = max(cols[5].need, Width(Sanitize(c.summary())))
	}
	for i := range cols {
		cols[i].need = max(cols[i].need, Width(cols[i].title))
	}
	cols = layout(cols, p.w-3, []int{7, 1, 4, 2})
	p.tableHeader(y0, cols, "")
	if !m.loaded {
		return
	}
	if len(rows) == 0 {
		if len(m.acts) > 0 {
			p.empty(y0+2, n-1, "No tool call matches the filter or search.", "Press Esc to clear it.")
		} else {
			p.empty(y0+2, n-1, "No tool call has been recorded yet.",
				"'agent-tag hook' appends to actions.jsonl as agents call tools ('integrate <agent> --audit' sets it up).",
				"top --otel-log <file> follows an agent's OpenTelemetry export, Claude Code or Codex.")
		}
		return
	}
	for i := 0; i < n && ls.top+i < len(rows); i++ {
		c := rows[ls.top+i]
		y := y0 + 1 + i
		x := 2
		for _, col := range cols {
			p.callCell(x, y, col, c)
			x += col.w + 2
		}
		if ls.top+i == ls.cur {
			p.selected(y)
		}
	}
}

func (p *painter) callCell(x, y int, col colSpec, c *call) {
	a := c.first()
	text, st := "", p.th.Normal
	switch col.title {
	case "TIME":
		text, st = p.eventTime(c.time()), p.th.Dim
	case "SRC":
		text, st = c.source(), p.th.Dim
	case "AGENT":
		text = Sanitize(p.m.agentLabel(a))
	case "TOOL":
		text = Sanitize(a.Tool)
	case "CLASS":
		text, st = Sanitize(c.class()), p.th.Dim
	case "WHAT":
		text = Sanitize(c.summary())
		if c.secret() && col.w > 4 {
			// a call that names a credential path: a mark before the words, in the warning style
			p.put(x, y, "! ", p.th.Warn)
			p.put(x+2, y, Pad(text, col.w-2, false, p.ascii), st)
			return
		}
	case "RESULT":
		text = c.result(p.now)
		st = p.resultStyle(text)
		if text == "denied" || text == "error" {
			text = ClassInvalid.Symbol(p.ascii) + " " + text
		}
	case "TOOK":
		if d, ok := c.took(); ok {
			text, st = dur(d), p.th.Dim
		}
	}
	if text == "" {
		text, st = p.dash(), p.th.Dim
	}
	p.put(x, y, Pad(text, col.w, col.right, p.ascii), st)
}

// activityDetail lists what is known about a tool call. The arguments are
// not in it: the record holds a short summary and a size, and an agent's
// OpenTelemetry export is read for names and ids only.
func (p *painter) activityDetail(c *call) []dline {
	m := p.m
	n := p.th.Normal
	a := c.first()
	var out []dline
	res := c.result(p.now)
	out = append(out, dline{label: "call", value: p.join(Sanitize(a.Tool), labeled("class", c.class()), labeled("summary", c.summary())), st: n})
	if res != "" {
		status := ""
		if st := statusOf(c); st != res {
			status = labeled("status", st)
		}
		out = append(out, dline{label: "result", value: p.join(res, status, labeled("exit", exitOf(c))), st: p.resultStyle(res)})
	}
	if c.pre != nil {
		out = append(out, dline{label: "decision", value: p.join(c.pre.Decision, labeled("event", c.pre.Event)), st: n})
		if c.pre.Scope != "" {
			st := p.th.Warn
			if c.denied() {
				st = p.th.Class[ClassInvalid]
			}
			out = append(out, dline{label: "scope", value: p.join(scopeWord(c.pre.Scope), Sanitize(c.pre.ScopeMatcher), labeled("by", Sanitize(c.pre.ScopeBy)), Sanitize(c.pre.ScopeDetail)), st: st})
		}
		if c.secret() {
			out = append(out, dline{label: "secret", value: p.join("names a credential path", Sanitize(strings.Join(c.secretClasses(), ", "))), st: p.th.Warn})
		}
		if c.pre.AuthZEN != "" {
			st := p.th.Dim
			if c.pre.AuthZEN != "allow" {
				st = p.th.Warn
				if c.denied() {
					st = p.th.Class[ClassInvalid]
				}
			}
			out = append(out, dline{label: "pdp", value: p.join(Sanitize(c.pre.AuthZEN), Sanitize(c.pre.AuthZENReason)), st: st})
		}
	}
	if ag := m.agentOf(a); ag != nil {
		out = append(out, dline{label: "agent", badge: ag.Class.Symbol(p.ascii) + " " + ag.Class.Label(), badgeSt: p.th.Badge[ag.Class],
			value: p.join(Sanitize(ag.Label()), labeled("owner", ag.Owner), labeled("pid", itoaPos(ag.PID))), st: n})
	} else if a.Kind != "" {
		out = append(out, dline{label: "agent", value: Sanitize(a.Kind) + " (not running now, or no tag on the record)", st: p.th.Dim})
	}
	if a.TagID != "" {
		out = append(out, dline{label: "tag", value: Sanitize(a.TagID), st: n})
	}
	when := p.ts(a.Time)
	if d, ok := c.took(); ok {
		when += ", ran " + dur(d)
	}
	out = append(out, dline{label: "time", value: when, st: n})
	out = append(out, dline{label: "source", value: p.join(sourceWord(c), labeled("host", a.Host)), st: n})
	if a.SessionID != "" {
		out = append(out, dline{label: "session", value: Sanitize(a.SessionID), st: p.th.Dim})
	}
	if a.CallID != "" {
		out = append(out, dline{label: "call id", value: Sanitize(a.CallID), st: p.th.Dim})
	}
	if a.LaunchID != "" {
		out = append(out, dline{label: "launch id", value: Sanitize(a.LaunchID), st: p.th.Dim})
	}
	if a.ArgsBytes > 0 {
		out = append(out, dline{label: "arguments", value: strconv.Itoa(a.ArgsBytes) + " bytes, not shown", st: p.th.Dim})
	}
	return out
}

func sourceWord(c *call) string {
	switch c.source() {
	case "both":
		return "the agent's tool hook and its OpenTelemetry export"
	case "otel":
		return "the agent's OpenTelemetry export"
	}
	return "the agent's tool hook"
}

func statusOf(c *call) string {
	if c.post == nil {
		return ""
	}
	return c.post.Status
}

func exitOf(c *call) string {
	if c.post == nil || !c.post.HasExit {
		return ""
	}
	return strconv.Itoa(c.post.Exit)
}

// scopeWord says in words what the record's scope state means.
func scopeWord(s string) string {
	switch s {
	case "denied":
		return "refused by the tool scope"
	case "would-deny":
		return "would be refused (report mode, the call ran)"
	case "cannot-tell":
		return "part of the command could not be read"
	}
	return Sanitize(s)
}
