package tui

import "strconv"

// The Approvals tab (the Pending views of docs/approvals.md): the tool calls and gateway routes that a require_approval
// rule holds until a person approves them. The screen never approves: each
// row shows the command that does, as text to copy, as 'top' shows the
// revoke command of an agent whose tag lapsed.

const (
	statePending  = "pending"
	stateApproved = "approved"
)

// pendingSymbol is the badge symbol of a request's state.
func (p *painter) pendingSymbol(state string) string {
	if state == stateApproved {
		return ClassMine.Symbol(p.ascii)
	}
	if p.ascii {
		return "!"
	}
	return "⏸"
}

func (p *painter) pendingStyle(state string) Style {
	if state == stateApproved {
		return p.th.Class[ClassMine]
	}
	return p.th.Warn
}

// whatText is the WHAT column: the tool and what it was asked to do.
func whatText(a *Approval) string {
	w := Sanitize(a.Tool)
	if d := Sanitize(a.Detail); d != "" {
		w += ": " + d
	}
	return w
}

func (p *painter) pendingList(y0, listH int) {
	m := p.m
	rows := m.pendingRows()
	ls := &m.lists[listPending]
	if listH <= 0 {
		return
	}
	n := p.listRows(listH)
	ls.scrollTo(n)
	cols := []colSpec{
		{title: "ASKED", fixed: 11},
		{title: "STATE", fixed: 10},
		{title: "WHERE", fixed: 7},
		{title: "WHAT", flex: true, min: 14},
		{title: "RULE", flex: true, min: 8},
		{title: "TIMES", fixed: 5, right: true},
	}
	for i := range rows {
		cols[3].need = max(cols[3].need, Width(whatText(rows[i])))
		cols[4].need = max(cols[4].need, Width(Sanitize(rows[i].Rule)))
	}
	for i := range cols {
		cols[i].need = max(cols[i].need, Width(cols[i].title))
	}
	cols = layout(cols, p.w-3, []int{2, 4})
	p.tableHeader(y0, cols, "")
	if !m.loaded {
		return
	}
	if len(rows) == 0 {
		if len(m.data.Approvals) > 0 {
			p.empty(y0+2, n-1, "No request matches the filter or search.", "Press Esc to clear it.")
		} else {
			p.empty(y0+2, n-1, "Nothing waits for an approval.",
				"A require_approval rule holds a call until a person runs 'agent-tag approve' (docs/approvals.md).",
				"Reading "+Sanitize(m.data.ApprovalDir)+".")
		}
		return
	}
	for i := 0; i < n && ls.top+i < len(rows); i++ {
		a := rows[ls.top+i]
		y := y0 + 1 + i
		x := 2
		for _, c := range cols {
			p.pendingCell(x, y, c, a)
			x += c.w + 2
		}
		if ls.top+i == ls.cur {
			p.selected(y)
		}
	}
}

func (p *painter) pendingCell(x, y int, c colSpec, a *Approval) {
	text, st := "", p.th.Normal
	switch c.title {
	case "ASKED":
		text, st = p.eventTime(a.Last), p.th.Dim
	case "STATE":
		text, st = p.pendingSymbol(a.State)+" "+a.State, p.pendingStyle(a.State)
	case "WHERE":
		text, st = Sanitize(a.Surface), p.th.Dim
	case "WHAT":
		text = whatText(a)
	case "RULE":
		text = Sanitize(a.Rule)
	case "TIMES":
		if a.Count > 0 {
			text = strconv.Itoa(a.Count)
		}
	}
	if text == "" {
		text, st = p.dash(), p.th.Dim
	}
	p.put(x, y, Pad(text, c.w, c.right, p.ascii), st)
}

// pendingDetail is the detail pane of a request: what it is, who asked, and
// the command that approves it.
func (p *painter) pendingDetail(a *Approval) []dline {
	n := p.th.Normal
	out := []dline{
		{label: "state", badge: p.pendingSymbol(a.State) + " " + a.State, badgeSt: p.pendingStyle(a.State), value: p.stateMeaning(a), st: n},
		{label: "call", value: whatText(a), st: n},
	}
	if a.State == stateApproved {
		v := "until " + p.ts(a.Expires)
		if a.Once {
			v += ", one use"
		}
		if a.ApprovedBy != "" {
			v += p.sep() + "approver key " + Sanitize(a.ApprovedBy)
		}
		out = append(out, dline{label: "approved", value: v, st: p.th.Class[ClassMine]})
	} else {
		out = append(out, dline{label: "approve", value: Sanitize(a.Command) + " --ttl 10m", st: p.th.Key})
		out = append(out, dline{label: "", value: "run it with your approver key; --once makes it good for one use. This screen never approves.", st: p.th.Dim})
	}
	if a.Previous != "" {
		out = append(out, dline{label: "earlier", value: "an earlier approval of this request no longer counts: " + Sanitize(a.Previous), st: p.th.Warn})
	}
	rule := Sanitize(a.Rule)
	if a.Message != "" {
		rule += ": " + Sanitize(a.Message)
	}
	out = append(out, dline{label: "rule", value: rule, st: n})
	if a.TagID != "" {
		out = append(out, dline{label: "tag", value: Sanitize(a.TagID), st: n})
	}
	if v := p.join(Sanitize(a.Kind), labeled("host", a.Host)); v != "" {
		out = append(out, dline{label: "agent", value: v, st: n})
	}
	out = append(out, dline{label: "asked", value: plural(a.Count, "time", "times") + ", first " + p.ts(a.Created) + ", last " + p.ts(a.Last), st: n})
	if a.Launch != "" {
		out = append(out, dline{label: "launch id", value: Sanitize(a.Launch), st: p.th.Dim})
	}
	if a.Session != "" {
		out = append(out, dline{label: "session", value: Sanitize(a.Session), st: p.th.Dim})
	}
	out = append(out, dline{label: "request", value: Sanitize(a.Request), st: p.th.Dim})
	return out
}

func (p *painter) stateMeaning(a *Approval) string {
	if a.State == stateApproved {
		return "a person approved it; the agent's retry passes while the approval lasts"
	}
	if a.Surface == "gateway" {
		return "the gateway refused the request until a person approves it"
	}
	return "the hook refused the call until a person approves it"
}

// pendingSummary is the count line of the Pending tab.
func (p *painter) pendingSummary() (left string, info []string) {
	m := p.m
	pending := m.pendingCount()
	approved := len(m.data.Approvals) - pending
	left = strconv.Itoa(pending) + " pending, " + strconv.Itoa(approved) + " approved"
	ls := &m.lists[listPending]
	if g := pendingGroups[ls.filter]; g != "all" {
		info = append(info, "filter: "+g)
	}
	if ls.query != "" {
		info = append(info, "search: "+strconv.Quote(Sanitize(ls.query)))
	}
	if d := Sanitize(m.data.ApprovalDir); d != "" {
		info = append(info, d)
	}
	return left, info
}

// approvalsTabLabel is the label of the Approvals tab (the dashboard's page of
// the same name); it carries the number of requests that wait for a person, so
// that it shows from the other tabs.
func (p *painter) approvalsTabLabel(name string) string {
	label := " 4 " + name + " "
	if n := p.m.pendingCount(); n > 0 {
		label = " 4 " + name + " " + strconv.Itoa(n) + " "
	}
	return label
}
