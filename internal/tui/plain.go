package tui

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

// PlainOptions configure WritePlain.
type PlainOptions struct {
	// Width is the line width; 0 means 100.
	Width int
	// ASCII uses plain ASCII symbols.
	ASCII bool
}

// WritePlain writes the agents as a plain-text table, without escape
// sequences, for pipes, files and terminals that cannot run the interface:
// one line of counts, one row per agent with the columns of the Agents tab
// (worst verdicts first), then the reason of every claim that does not hold.
func WritePlain(w io.Writer, d Data, now time.Time, opt PlainOptions) error {
	width := opt.Width
	if width <= 0 {
		width = 100
	}
	width = max(width, 60)
	n := counts(d.Agents)
	var parts []string
	for c := Class(0); c < numClasses; c++ {
		if c == ClassVerified && n[c] == 0 {
			continue
		}
		parts = append(parts, strconv.Itoa(n[c])+" "+c.Label())
	}
	dev := Sanitize(d.Device)
	if dev != "" {
		dev = " on " + dev
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%d agents%s: %s\n", len(d.Agents), dev, strings.Join(parts, ", "))
	pending := 0
	for i := range d.Approvals {
		if d.Approvals[i].State == statePending {
			pending++
		}
	}
	if pending > 0 {
		fmt.Fprintf(&b, "%s waiting for an approval: agent-tag approve --list\n", plural(pending, "request", "requests"))
	}
	if len(d.Agents) > 0 {
		m := NewModel(Options{Theme: ThemeByName("mono"), ASCII: opt.ASCII}, width, len(d.Agents)+2)
		m.data, m.loaded, m.now = d, true, now
		m.lists[listAgents].cur = -1 // no selection
		p := &painter{m: m, c: NewCanvas(width, len(d.Agents)+2), th: m.th, w: width, h: len(d.Agents) + 2, ascii: opt.ASCII, now: now, plain: true}
		p.agentList(0, len(d.Agents)+2)
		for y := range p.c.H {
			// The table leaves two cells for the selection marker.
			if row := strings.TrimPrefix(p.c.Row(y), "  "); row != "" {
				b.WriteString(row + "\n")
			}
		}
		for i := range d.Agents {
			a := &d.Agents[i]
			if a.Class != ClassInvalid {
				continue
			}
			why := Sanitize(strings.TrimSpace(a.Reason + ": " + a.Detail))
			fmt.Fprintf(&b, "invalid: pid %d %s - %s\n", a.PID, Sanitize(a.Label()), why)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}
