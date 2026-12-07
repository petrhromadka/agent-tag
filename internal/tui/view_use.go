package tui

import (
	"strconv"
	"strings"

	"github.com/petrhromadka/agent-tag/internal/ui"
)

// The use view of the gateway tab: how much of each quota a tag has used,
// and why the gateway refused requests. It is the same log the launches come
// from, added up by 'agent-tag top' (gateway.Aggregator).

// gauge draws how full a limit is in w cells: blocks and shades, or # and -
// on a terminal that cannot be trusted with them. The numbers always stand
// beside it, so the gauge is never the only carrier of the state.
func gauge(frac float64, w int, ascii bool) string {
	if frac < 0 {
		frac = 0
	}
	if frac > 1 {
		frac = 1
	}
	n := int(frac*float64(w) + 0.5)
	if frac > 0 && n == 0 {
		n = 1
	}
	full, empty := "█", "░"
	if ascii {
		full, empty = "#", "-"
	}
	return strings.Repeat(full, n) + strings.Repeat(empty, w-n)
}

// gaugeStyle colors a gauge by how full it is: ok, nearly used up, used up.
func (p *painter) gaugeStyle(frac float64) Style {
	switch {
	case frac >= 1:
		return p.th.Class[ClassInvalid]
	case frac >= 0.8:
		return p.th.Warn
	}
	return p.th.Class[ClassMine]
}

// compact writes a count in few characters, three significant digits: 950,
// 12.4k, 1.01M.
func compact(n int64) string {
	var unit string
	var div float64
	switch {
	case n >= 1_000_000:
		unit, div = "M", 1e6
	case n >= 1000:
		unit, div = "k", 1e3
	default:
		return strconv.FormatInt(n, 10)
	}
	v := float64(n) / div
	prec := 0
	switch {
	case v < 10:
		prec = 2
	case v < 100:
		prec = 1
	}
	s := strconv.FormatFloat(v, 'f', prec, 64)
	if prec > 0 {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return s + unit
}

// commas writes a count with a comma between thousands.
func commas(n int64) string {
	s := strconv.FormatInt(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// requestsFill is how much of its minute a bucket has used.
func (q *GWQuota) requestsFill() float64 {
	if !q.HasRate || q.RPM <= 0 {
		return 0
	}
	return 1 - float64(q.RequestsLeft)/float64(q.RPM)
}

func (q *GWQuota) tokensFill() float64 {
	if q.TokensLimit <= 0 {
		return 0
	}
	return float64(q.TokensUsed) / float64(q.TokensLimit)
}

const gaugeW = 8

// gatewayUseList draws the use view: one row per quota rule and tag, then one
// per reason of refusals.
func (p *painter) gatewayUseList(y0, listH int) {
	m := p.m
	rows := m.gwRows()
	ls := &m.lists[listGateway]
	if listH <= 0 {
		return
	}
	n := p.listRows(listH)
	ls.scrollTo(n)
	cols := []colSpec{
		{title: "QUOTA", flex: true, min: 6},
		{title: "AGENT", flex: true, min: 8},
		{title: "REQUESTS", fixed: gaugeW + 1 + 7},
		{title: "TOKENS TODAY", fixed: gaugeW + 1 + 12},
		{title: "REFUSED", fixed: 7, right: true},
		{title: "WOULD", fixed: 5, right: true},
		{title: "LAST", fixed: 11},
	}
	for _, r := range rows {
		if q := r.quota; q != nil {
			cols[0].need = max(cols[0].need, Width(Sanitize(q.Rule)))
			cols[1].need = max(cols[1].need, Width(Sanitize(agentLabel(q))))
		}
	}
	for i := range cols {
		cols[i].need = max(cols[i].need, Width(cols[i].title))
	}
	cols = layout(cols, p.w-3, []int{6, 5, 1, 3})
	p.tableHeader(y0, cols, "")
	if m.gw == nil {
		return
	}
	if len(rows) == 0 {
		p.empty(y0+2, n-1, "The gateway log has no quota use and no refusals.",
			"Quotas come from the 'quotas' of the gateway --policy file; refusals are logged in require mode.")
		return
	}
	for i := 0; i < n && ls.top+i < len(rows); i++ {
		r := rows[ls.top+i]
		y := y0 + 1 + i
		if d := r.denial; d != nil {
			head, hst := p.refusedSymbol()+" refused", p.th.Class[ClassInvalid]
			if d.Refused == 0 { // observe mode: logged, not enforced
				head, hst = "! observed", p.th.Warn
			}
			x := p.segs(2, y, seg{Pad(head, 10, false, p.ascii), hst})
			x = p.segs(x+2, y, seg{Sanitize(ui.ReasonTitle(d.Reason)), p.th.Normal})
			if d.Rule != "" {
				x = p.segs(x+2, y, seg{Sanitize(d.Rule), p.th.Dim})
			}
			var parts []string
			if d.Refused > 0 {
				parts = append(parts, strconv.Itoa(d.Refused)+" refused")
			}
			if d.Observed > 0 {
				parts = append(parts, strconv.Itoa(d.Observed)+" would be refused")
			}
			text := strings.Join(parts, ", ")
			p.right(y, seg{Truncate(text, max(0, p.w-x-4), p.ascii), p.th.Normal})
		} else {
			x := 2
			for _, c := range cols {
				p.useCell(x, y, c, r.quota)
				x += c.w + 2
			}
		}
		if ls.top+i == ls.cur {
			p.selected(y)
		}
	}
}

func (p *painter) refusedSymbol() string {
	if p.ascii {
		return "x"
	}
	return "✗"
}

// agentLabel names the agent of a quota row: its agent name, else its
// owner, else the start of its tag id.
func agentLabel(q *GWQuota) string {
	switch {
	case q.Agent != "":
		return q.Agent
	case q.Owner != "":
		return q.Owner
	}
	return shortLaunch(q.TagID)
}

func (p *painter) useCell(x, y int, c colSpec, q *GWQuota) {
	text, st := "", p.th.Normal
	switch c.title {
	case "QUOTA":
		text = Sanitize(q.Rule)
	case "AGENT":
		text, st = Sanitize(agentLabel(q)), p.th.Normal
	case "REQUESTS":
		if q.HasRate {
			f := q.requestsFill()
			x = p.put(x, y, gauge(f, gaugeW, p.ascii), p.gaugeStyle(f))
			p.put(x, y, Pad(" "+strconv.Itoa(q.RequestsLeft)+"/"+strconv.Itoa(q.RPM), c.w-gaugeW, false, p.ascii), p.th.Normal)
			return
		}
	case "TOKENS TODAY":
		if q.TokensLimit > 0 {
			f := q.tokensFill()
			x = p.put(x, y, gauge(f, gaugeW, p.ascii), p.gaugeStyle(f))
			p.put(x, y, Pad(" "+compact(q.TokensUsed)+"/"+compact(q.TokensLimit), c.w-gaugeW, false, p.ascii), p.th.Normal)
			return
		}
	case "REFUSED":
		if q.Refused > 0 {
			text, st = strconv.Itoa(q.Refused), p.th.Class[ClassInvalid]
		}
	case "WOULD":
		if q.Observed > 0 {
			text, st = strconv.Itoa(q.Observed), p.th.Warn
		}
	case "LAST":
		text, st = p.eventTime(q.Last), p.th.Dim
	}
	if text == "" {
		text, st = p.dash(), p.th.Dim
	}
	p.put(x, y, Pad(text, c.w, c.right, p.ascii), st)
}

// useDetail lists what is known about a quota of a tag or a reason of
// refusals.
func (p *painter) useDetail(r gwRow) []dline {
	n := p.th.Normal
	if d := r.denial; d != nil {
		out := []dline{
			{label: "refusals", badge: p.refusedSymbol() + " refused", badgeSt: p.th.Class[ClassInvalid], value: Sanitize(reasonWords(d.Reason)), st: n},
		}
		if d.Rule != "" {
			out = append(out, dline{label: "rule", value: Sanitize(d.Rule), st: n})
		}
		out = append(out, dline{label: "requests", value: strconv.Itoa(d.Refused) + " refused, " + strconv.Itoa(d.Observed) + " more would be refused in require mode", st: n})
		if d.Status > 0 {
			out = append(out, dline{label: "status", value: "HTTP " + strconv.Itoa(d.Status), st: n})
		}
		return append(out, dline{label: "newest", value: p.ts(d.Last), st: p.th.Dim})
	}
	q := r.quota
	out := []dline{{label: "quota", value: Sanitize(q.Rule), st: n}}
	if v := p.join(Sanitize(q.Agent), Sanitize(q.Owner)); v != "" {
		out = append(out, dline{label: "agent", value: v, st: n})
	}
	if q.TagID != "" {
		out = append(out, dline{label: "tag", value: Sanitize(q.TagID), st: n})
	}
	if q.HasRate {
		out = append(out, dline{label: "rate", value: strconv.Itoa(q.RequestsLeft) + " left of " + strconv.Itoa(q.RPM) + " a minute", st: n})
	}
	if q.TokensLimit > 0 {
		out = append(out, dline{label: "tokens", value: commas(q.TokensUsed) + " of " + commas(q.TokensLimit) + " used today (UTC); the log shows " +
			commas(q.TokensIn) + " in and " + commas(q.TokensOut) + " out", st: n})
		if q.Unknown > 0 {
			out = append(out, dline{label: "unread", value: strconv.Itoa(q.Unknown) + " responses had no usage that could be read and are not counted", st: p.th.Warn})
		}
	}
	out = append(out, dline{label: "requests", value: strconv.Itoa(q.Requests) + " counted, " + strconv.Itoa(q.Refused) + " refused, " + strconv.Itoa(q.Observed) + " would be refused in require mode", st: n})
	return append(out, dline{label: "newest", value: p.ts(q.Last), st: p.th.Dim})
}
