package report

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// Stack order of the bars, bottom to top: the groups that hold sit at the
// bottom, so that the groups that need a look stand out on top.
var stackOrder = []Group{GroupVerified, GroupOther, GroupUntagged, GroupInvalid}

// groupClass is the CSS class that colors a group.
func groupClass(g Group) string {
	return [...]string{"g-invalid", "g-untagged", "g-other", "g-verified"}[g]
}

func esc(s string) string { return html.EscapeString(strip(s)) }

// mixBar is the stacked bar of the verdict shares of one tally. Segments
// are separated by a gap, and every segment carries a <title>, so a reader
// can hover for the counts.
func mixBar(t Tally, width, height int) string {
	if t.Total == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="mix" viewBox="0 0 %d %d" preserveAspectRatio="none" width="%d" height="%d" role="img" aria-label="%s">`, width, height, width, height, esc(mixLabel(t)))
	x := 0.0
	usable := float64(width)
	for _, g := range []Group{GroupInvalid, GroupUntagged, GroupOther, GroupVerified} {
		n := t.Count(g)
		if n == 0 {
			continue
		}
		w := usable * float64(n) / float64(t.Total)
		gap := 0.0
		if w > 3 && x+w < usable-0.5 {
			gap = 1.5
		}
		fmt.Fprintf(&b, `<rect class="%s" x="%.2f" y="0" width="%.2f" height="%d" rx="1.5"><title>%s: %d</title></rect>`, groupClass(g), x, w-gap, height, g.Name(), n)
		x += w
	}
	b.WriteString(`</svg>`)
	return b.String()
}

func mixLabel(t Tally) string {
	var parts []string
	for _, g := range []Group{GroupInvalid, GroupUntagged, GroupOther, GroupVerified} {
		if n := t.Count(g); n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToLower(g.Name())))
		}
	}
	return strings.Join(parts, ", ")
}

// summaryBar is the proportion bar of the summary, with the count written
// into each segment. It is HTML, not SVG: its numbers must keep their size
// when the page narrows, which a scaled SVG cannot do.
func summaryBar(t Tally) string {
	if t.Total == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<div class="summary-bar" role="img" aria-label="%s">`, esc(mixLabel(t)))
	for _, g := range []Group{GroupInvalid, GroupUntagged, GroupOther, GroupVerified} {
		if n := t.Count(g); n > 0 {
			fmt.Fprintf(&b, `<span class="%s" style="flex:%d" title="%s: %d">%d</span>`, groupClass(g), n, g.Name(), n, n)
		}
	}
	b.WriteString(`</div>`)
	return b.String()
}

// timelineChart draws the launches per bucket as stacked bars. width is the
// viewBox width; the SVG scales to its container.
func timelineChart(tl Timeline, width int, class string) string {
	if len(tl.Buckets) == 0 {
		return ""
	}
	const height = 230
	const left, right, top, bottom = 34, 8, 12, 34
	maxN := 0
	for _, b := range tl.Buckets {
		if b.Total > maxN {
			maxN = b.Total
		}
	}
	ticks := niceTicks(maxN)
	top1 := ticks[len(ticks)-1]
	plotW := float64(width - left - right)
	plotH := float64(height - top - bottom)
	slot := plotW / float64(len(tl.Buckets))
	barW := slot * 0.74
	if barW > 44 {
		barW = 44
	}
	y := func(n int) float64 { return float64(top) + plotH - plotH*float64(n)/float64(top1) }

	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="timeline %s" viewBox="0 0 %d %d" role="img" aria-label="%s">`, class, width, height, esc(timelineLabel(tl)))
	for _, tk := range ticks {
		fmt.Fprintf(&b, `<line class="grid" x1="%d" x2="%d" y1="%.1f" y2="%.1f"/><text class="axis" x="%d" y="%.1f" text-anchor="end">%d</text>`,
			left, width-right, y(tk), y(tk), left-6, y(tk)+4, tk)
	}
	for i, bk := range tl.Buckets {
		cx := float64(left) + slot*(float64(i)+0.5)
		x := cx - barW/2
		cum := 0
		fmt.Fprintf(&b, `<g class="bar"><title>%s</title>`, esc(bucketTitle(tl, bk)))
		for _, g := range stackOrder {
			n := bk.Count(g)
			if n == 0 {
				continue
			}
			y0, y1 := y(cum+n), y(cum)
			fmt.Fprintf(&b, `<rect class="%s" x="%.2f" y="%.2f" width="%.2f" height="%.2f"/>`, groupClass(g), x, y0, barW, y1-y0-0.8)
			cum += n
		}
		if bk.Total == 0 {
			fmt.Fprintf(&b, `<rect class="empty" x="%.2f" y="%.2f" width="%.2f" height="1.5"/>`, x, y(0)-1.5, barW)
		}
		b.WriteString(`</g>`)
	}
	// X labels: the first, the middle and the last bucket, so that they
	// never collide.
	idx := []int{0}
	if n := len(tl.Buckets); n > 2 {
		idx = append(idx, n/2)
	}
	if n := len(tl.Buckets); n > 1 {
		idx = append(idx, n-1)
	}
	for k, i := range idx {
		cx := float64(left) + slot*(float64(i)+0.5)
		anchor := "middle"
		switch {
		case k == 0 && len(idx) > 1:
			anchor = "start"
			cx = float64(left)
		case k == len(idx)-1 && len(idx) > 1:
			anchor = "end"
			cx = float64(width - right)
		}
		fmt.Fprintf(&b, `<text class="axis" x="%.1f" y="%d" text-anchor="%s">%s</text>`, cx, height-bottom+18, anchor, esc(axisTime(tl, tl.Buckets[i].Start)))
	}
	b.WriteString(`</svg>`)
	return b.String()
}

func timelineLabel(tl Timeline) string {
	total := 0
	for _, b := range tl.Buckets {
		total += b.Total
	}
	return fmt.Sprintf("Launches per %s from %s to %s: %d in total", bucketName(tl.Bucket), tl.First.Format("2006-01-02 15:04"), tl.Last.Format("2006-01-02 15:04"), total)
}

func bucketTitle(tl Timeline, b Bucket) string {
	start := b.Start.Format("2006-01-02 15:04")
	if tl.Bucket >= 24*time.Hour {
		start = b.Start.Format("2006-01-02")
	}
	if b.Total == 0 {
		return start + " UTC: no launches"
	}
	return fmt.Sprintf("%s UTC: %d launch%s (%s)", start, b.Total, plural(b.Total, "", "es"), mixLabel(b.Tally))
}

// axisTime formats an axis label: only the date for day buckets and wider,
// the date and the time for narrower ones.
func axisTime(tl Timeline, t time.Time) string {
	if tl.Bucket >= 24*time.Hour {
		return t.Format("2006-01-02")
	}
	if tl.Last.Sub(tl.First) < 24*time.Hour {
		return t.Format("15:04") + " UTC"
	}
	return t.Format("01-02 15:04")
}

func bucketName(d time.Duration) string {
	switch {
	case d%(7*24*time.Hour) == 0:
		return "week"
	case d == 24*time.Hour:
		return "day"
	case d >= time.Hour && d%time.Hour == 0:
		if d == time.Hour {
			return "hour"
		}
		return fmt.Sprintf("%d hours", d/time.Hour)
	}
	if d == time.Minute {
		return "minute"
	}
	return fmt.Sprintf("%d minutes", d/time.Minute)
}

// niceTicks returns the y ticks for a maximum: whole numbers from 0 in the
// first of the steps 1, 2, 5, 10, 20, 50 ... that gives at most five ticks.
func niceTicks(max int) []int {
	if max < 1 {
		max = 1
	}
	step := oneTwoFive(max)
	var out []int
	for v := 0; ; v += step {
		out = append(out, v)
		if v >= max {
			break
		}
	}
	return out
}

func oneTwoFive(max int) int {
	for mag := 1; ; mag *= 10 {
		for _, m := range []int{1, 2, 5} {
			if max/(m*mag) <= 4 {
				return m * mag
			}
		}
	}
}
