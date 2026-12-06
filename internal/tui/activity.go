package tui

import (
	"sort"
	"strconv"
	"strings"
	"time"
)

// maxActivity is how many tool calls the Activity tab keeps.
const maxActivity = 3000

// actGroups are the filters of the Activity tab.
var actGroups = []string{"all", "shell", "file", "mcp", "web", "other", "prompt", "failed", "denied"}

// runningFor is how long a call that has a before-record and no after-record
// is shown as running; after it the row says there is no result.
const runningFor = 2 * time.Minute

// call is one tool call of an agent: the record before the tool ran and the
// record after it, joined by the session and the agent's call id. A call that
// has no id (a prompt, or an agent that gives none) stands alone.
type call struct {
	seq       int
	pre, post *Activity
	// hook and otel say which sources reported the call: the same call
	// reported by an agent's hook and by its OpenTelemetry export is one row.
	hook, otel bool
}

// first is the record the row shows its tool, class and summary from.
func (c *call) first() *Activity {
	if c.pre != nil {
		return c.pre
	}
	return c.post
}

func (c *call) time() time.Time { return c.first().Time }

// class is the tool class of the call: the one the before-record names, or,
// when that record could not tell (Codex's tool decision does not say that a
// tool is an MCP tool), the after-record's.
func (c *call) class() string {
	if c.pre != nil && (c.pre.Class != "other" || c.post == nil) {
		return c.pre.Class
	}
	return c.post.Class
}

// summary is the short summary of the call, from whichever record has one.
func (c *call) summary() string {
	if c.pre != nil && c.pre.Summary != "" {
		return c.pre.Summary
	}
	if c.post != nil {
		return c.post.Summary
	}
	return ""
}

// result is the word of the RESULT column.
func (c *call) result(now time.Time) string {
	switch {
	case c.class() == "prompt":
		return ""
	case c.denied():
		return "denied"
	case c.pre != nil && c.pre.Decision == "ask":
		return "undecided"
	case c.pre != nil && c.pre.Scope == "would-deny":
		return "would deny"
	case c.post != nil && c.post.Status == "error":
		return "error"
	case c.post != nil && c.post.Status == "ok":
		return "ok"
	case c.post != nil:
		return "done"
	case now.Sub(c.time()) < runningFor:
		return "running"
	}
	return "no result"
}

// took is how long the tool ran, when both records are there.
func (c *call) took() (time.Duration, bool) {
	if c.pre == nil || c.post == nil || c.post.Time.Before(c.pre.Time) {
		return 0, false
	}
	return c.post.Time.Sub(c.pre.Time), true
}

func (c *call) source() string {
	switch {
	case c.hook && c.otel:
		return "both"
	case c.otel:
		return "otel"
	}
	return "hook"
}

func (c *call) failed() bool { return c.post != nil && c.post.Status == "error" }
func (c *call) denied() bool {
	return c.pre != nil && (c.pre.Decision == "deny" || c.pre.Decision == "denied:scope" || c.pre.Decision == "denied:rule" || c.pre.Decision == "denied:halt" || c.pre.Decision == "denied:authzen")
}

// secret says that the call names a path of the sensitive path list (the
// finding secret-access, on either record).
func (c *call) secret() bool {
	return (c.pre != nil && c.pre.Finding != "") || (c.post != nil && c.post.Finding != "")
}

// secretClasses are the class ids of the finding.
func (c *call) secretClasses() []string {
	if c.pre != nil && len(c.pre.Sensitive) > 0 {
		return c.pre.Sensitive
	}
	if c.post != nil {
		return c.post.Sensitive
	}
	return nil
}

func (c *call) group() string { return c.class() }

// callKey joins a pre and a post record: the agent's own session and call id.
func callKey(a *Activity) string {
	if a.CallID == "" || a.Class == "prompt" {
		return ""
	}
	return a.SessionID + "\x00" + a.CallID
}

// addActivity takes new action records in time order.
func (m *Model) addActivity(batch []Activity) {
	if len(batch) == 0 {
		return
	}
	if m.calls == nil {
		m.calls = map[string]*call{}
	}
	sort.SliceStable(batch, func(i, j int) bool { return batch[i].Time.Before(batch[j].Time) })
	for i := range batch {
		a := batch[i]
		m.actSeq++
		a.seq = m.actSeq
		c := m.calls[callKey(&a)]
		if c == nil || callKey(&a) == "" {
			c = &call{seq: a.seq}
			if k := callKey(&a); k != "" {
				m.calls[k] = c
			}
			m.acts = append(m.acts, c)
		}
		if a.Source == "otel" {
			c.otel = true
		} else {
			c.hook = true
		}
		if a.Phase == "post" {
			// The latest after-record wins: a hook and an export can both report one.
			if c.post == nil || !a.Time.Before(c.post.Time) {
				c.post = &a
			}
		} else if c.pre == nil || a.Time.Before(c.pre.Time) {
			c.pre = &a
		}
	}
	sort.SliceStable(m.acts, func(i, j int) bool { return m.acts[i].time().Before(m.acts[j].time()) })
	if n := len(m.acts) - maxActivity; n > 0 {
		for _, c := range m.acts[:n] {
			if k := callKey(c.first()); k != "" {
				delete(m.calls, k)
			}
		}
		m.acts = append([]*call(nil), m.acts[n:]...)
	}
}

// actRows returns the calls to show: filtered and searched, newest first.
func (m *Model) actRows() []*call {
	ls := &m.lists[listActivity]
	var out []*call
	for i := len(m.acts) - 1; i >= 0; i-- {
		c := m.acts[i]
		switch g := actGroups[ls.filter]; g {
		case "all":
		case "failed":
			if !c.failed() {
				continue
			}
		case "denied":
			if !c.denied() {
				continue
			}
		default:
			if c.group() != g {
				continue
			}
		}
		if !m.callMatches(c, ls.query) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (m *Model) callMatches(c *call, q string) bool {
	if q == "" {
		return true
	}
	a := c.first()
	hay := strings.ToLower(strings.Join([]string{
		a.Tool, c.class(), c.summary(), a.Kind, a.TagID, a.LaunchID, a.SessionID, a.CallID, a.Host, c.source(), c.result(m.now), m.agentLabel(a),
	}, "\x00"))
	return containsAll(hay, q)
}

// agentOf finds the running agent of a record by its tag id.
func (m *Model) agentOf(a *Activity) *Agent {
	if a.TagID == "" {
		return nil
	}
	for i := range m.data.Agents {
		if m.data.Agents[i].TagID == a.TagID {
			return &m.data.Agents[i]
		}
	}
	return nil
}

// agentLabel is the AGENT column: the agent the tag names when it runs now,
// else the agent product the hook or the export named.
func (m *Model) agentLabel(a *Activity) string {
	if ag := m.agentOf(a); ag != nil {
		return ag.Label()
	}
	if a.Kind != "" {
		return a.Kind
	}
	return ""
}

// activityCounts add up the calls for the summary line.
func (m *Model) activityCounts() (calls, failed, denied, prompts int, hook, otel int) {
	for _, c := range m.acts {
		if c.class() == "prompt" {
			prompts++
			continue
		}
		calls++
		if c.failed() {
			failed++
		}
		if c.denied() {
			denied++
		}
		if c.hook {
			hook++
		}
		if c.otel {
			otel++
		}
	}
	return
}

// wouldDenyCount is how many calls ran that the tool scope or a deny rule would
// have refused in enforce mode (the hook's report mode).
func (m *Model) secretCount() int {
	n := 0
	for _, c := range m.acts {
		if c.secret() {
			n++
		}
	}
	return n
}

func (m *Model) wouldDenyCount() int {
	n := 0
	for _, c := range m.acts {
		if c.pre != nil && c.pre.Scope == "would-deny" {
			n++
		}
	}
	return n
}

// dur formats the time a tool ran.
func dur(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "<1ms"
	case d < time.Second:
		return strconv.Itoa(int(d/time.Millisecond)) + "ms"
	case d < time.Minute:
		s := strconv.FormatFloat(d.Seconds(), 'f', 1, 64)
		return strings.TrimSuffix(s, ".0") + "s"
	}
	return Uptime(d)
}
