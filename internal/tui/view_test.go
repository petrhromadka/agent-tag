package tui

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The golden screens are the screenshots of docs/top.md: what a person sees
// in a terminal of that size, without colors.

func TestGoldenAgentsTab(t *testing.T) {
	golden(t, "agents-100x30", screen(loaded(t, 100, 30, Options{})))
}

func TestGoldenAgentsTabNarrow(t *testing.T) {
	golden(t, "agents-64x20", screen(loaded(t, 64, 20, Options{})))
}

func TestGoldenAgentsTabASCII(t *testing.T) {
	golden(t, "agents-100x24-ascii", screen(loaded(t, 100, 24, Options{ASCII: true})))
}

func TestGoldenDetailZoom(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(Key{Code: KeyEnter})
	golden(t, "detail-100x30", screen(m))
}

func TestGoldenInvalidSelected(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('f'))
	m.Key(R('f'))
	m.Key(R('f'))
	m.Key(Key{Code: KeyDown})
	golden(t, "invalid-100x30", screen(m))
}

func TestGoldenLogTab(t *testing.T) {
	m := loaded(t, 100, 24, Options{})
	m.Key(R('2'))
	golden(t, "log-100x24", screen(m))
}

// The configuration gate: a refused launch has the reason config and names
// the artifact, a launch it let through is a config record.
func TestGoldenConfigLog(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true}, 100, 24)
	m.Apply(demoConfigData(), nil, testNow)
	m.Key(R('2'))
	golden(t, "config-log-100x24", screen(m))
}

// The enforcement state: the lapsed count in the summary, the reason and
// outcome in place of the purpose, the enforce line of the detail pane and
// the enforced records of the log.
func TestGoldenEnforcedAgents(t *testing.T) {
	golden(t, "enforce-agents-100x30", screen(loadedEnforce(t, 100, 30)))
}

func TestGoldenEnforcedAgentsASCII(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono"), Gateway: true, ASCII: true}, 100, 24)
	m.Apply(demoEnforceData(), nil, testNow)
	golden(t, "enforce-agents-100x24-ascii", screen(m))
}

func TestGoldenEnforcedDetail(t *testing.T) {
	m := loadedEnforce(t, 100, 30)
	m.Key(Key{Code: KeyEnter})
	golden(t, "enforce-detail-100x30", screen(m))
}

func TestGoldenEnforcedLog(t *testing.T) {
	m := loadedEnforce(t, 100, 24)
	m.Key(R('2'))
	golden(t, "enforce-log-100x24", screen(m))
}

func TestGoldenGatewayView(t *testing.T) {
	m := loaded(t, 100, 24, Options{})
	m.Key(R('2'))
	m.Key(R('g'))
	golden(t, "gateway-100x24", screen(m))
}

func TestGoldenGatewayUse(t *testing.T) {
	m := loaded(t, 100, 24, Options{})
	m.Key(R('2'))
	m.Key(R('g'))
	m.Key(R('u'))
	golden(t, "gateway-use-100x24", screen(m))
}

func TestGatewayUseDetailAndColumns(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('2'))
	m.Key(R('g'))
	m.Key(R('u'))
	if rows := m.gwRows(); len(rows) != 6 || rows[0].quota == nil || rows[3].denial == nil {
		t.Fatalf("the use view lists quotas, then refusals: %+v", rows)
	}
	s := screen(m)
	for _, want := range []string{"QUOTA", "TOKENS TODAY", "daily-tokens", "1.01M/1M", "4/60", "quota-exceeded", "5 would be refused"} {
		if !strings.Contains(s, want) {
			t.Errorf("no %q in\n%s", want, s)
		}
	}
	if !strings.Contains(s, "3 responses had no usage that could be read") {
		t.Errorf("the detail pane of the first quota names the unread responses:\n%s", s)
	}
	for range 3 {
		m.Key(Key{Code: KeyDown})
	}
	if s := screen(m); !strings.Contains(s, "more would be refused in require mode") {
		t.Errorf("the detail of a refusal reason:\n%s", s)
	}
	m.Key(R('u'))
	if m.gwUse || len(m.gwRows()) != 3 {
		t.Error("u again goes back to the launches")
	}
	// A narrow screen drops columns instead of breaking the rows.
	m = loaded(t, 64, 20, Options{ASCII: true})
	m.Key(R('2'))
	m.Key(R('g'))
	m.Key(R('u'))
	if s := screen(m); !strings.Contains(s, "daily-tokens") || strings.ContainsAny(s, "█░✗") {
		t.Errorf("64 columns, ASCII:\n%s", s)
	}
}

func TestGoldenHelp(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('?'))
	golden(t, "help-100x30", screen(m))
}

func TestGoldenSearch(t *testing.T) {
	m := loaded(t, 100, 24, Options{})
	m.Key(R('/'))
	m.Type("platform")
	golden(t, "search-100x24", screen(m))
}

func TestGoldenEmpty(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono")}, 100, 20)
	m.Apply(Data{Time: testNow, Device: "laptop"}, nil, testNow)
	golden(t, "empty-100x20", screen(m))
}

func TestEveryRowFitsTheScreenAtEverySize(t *testing.T) {
	// No drawn text may run past the right edge or leave a wide character
	// cut in half: Put clips, so check the content of the last column.
	for _, ascii := range []bool{false, true} {
		for w := minW; w <= 130; w += 7 {
			for _, h := range []int{minH, 9, 14, 20, 31} {
				m := loaded(t, w, h, Options{ASCII: ascii})
				for _, keys := range []string{"", "2", "g", "1?", "1n", "1\r", "/x", "3", "3\r", "3ff"} {
					for _, r := range keys {
						if r == '\r' {
							m.Key(Key{Code: KeyEnter})
						} else {
							m.Key(R(r))
						}
					}
					c := m.View(testNow)
					for y := range c.H {
						if Width(c.Row(y)) > c.W {
							t.Fatalf("%dx%d keys %q: row %d is %d cells wide", w, h, keys, y, Width(c.Row(y)))
						}
					}
					m.Key(Key{Code: KeyEsc})
					m.Key(Key{Code: KeyEsc})
				}
			}
		}
	}
}

func TestExternalTextCannotInjectEscapes(t *testing.T) {
	d := demoData()
	evil := "\x1b[2J\x1b]0;pwned\x07\x1b[31mred\u202etxt"
	d.Agents[0].Name = evil
	d.Agents[0].Owner = evil
	d.Agents[0].Purpose = evil
	d.Agents[0].Image = evil
	d.Agents[0].Tree = []TreeNode{{0, evil, 1}}
	d.NewEvents[0].Name = evil
	d.NewEvents[0].Owner = evil
	d.Notes = []string{evil}
	for _, theme := range ThemeNames {
		m := NewModel(Options{Theme: ThemeByName(theme), Gateway: true}, 120, 40)
		m.Apply(d, nil, testNow)
		for _, keys := range []string{"", "\r", "2", "?", "n", "3"} {
			for _, r := range keys {
				if r == '\r' {
					m.Key(Key{Code: KeyEnter})
				} else {
					m.Key(R(r))
				}
			}
			out := string(m.View(testNow).ANSI(nil))
			// Strip the escape sequences the canvas itself writes; none of the
			// attacker's may remain.
			clean := stripKnown(out)
			if strings.ContainsAny(clean, "\x1b\x07\u202e") {
				t.Fatalf("theme %s keys %q: control characters from process data reach the terminal: %q", theme, keys, clean)
			}
			m.Key(Key{Code: KeyEsc})
		}
	}
}

// stripKnown removes the cursor moves and style sequences that Canvas.ANSI
// writes.
func stripKnown(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] == ';' || (s[j] >= '0' && s[j] <= '9')) {
				j++
			}
			if j < len(s) && (s[j] == 'm' || s[j] == 'H') {
				i = j
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var sgrRE = regexp.MustCompile("\x1b\\[([0-9;]*)m")

// colorParams returns the SGR parameters in out that set a color.
func colorParams(out string) []string {
	var found []string
	for _, m := range sgrRE.FindAllStringSubmatch(out, -1) {
		for _, p := range strings.Split(m[1], ";") {
			n, _ := strconv.Atoi(p)
			if (n >= 30 && n <= 38) || (n >= 40 && n <= 48) || (n >= 90 && n <= 107) {
				found = append(found, p)
			}
		}
	}
	return found
}

func TestMonoThemeWritesNoColors(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	for _, keys := range []string{"", "\r", "2", "?"} {
		for _, r := range keys {
			if r == '\r' {
				m.Key(Key{Code: KeyEnter})
			} else {
				m.Key(R(r))
			}
		}
		out := string(m.View(testNow).ANSI(nil))
		if c := colorParams(out); len(c) > 0 {
			t.Fatalf("mono output sets colors: %v", c)
		}
		m.Key(Key{Code: KeyEsc})
	}
	out := string(loaded(t, 100, 30, Options{}).View(testNow).ANSI(nil))
	if !strings.Contains(out, ";1m") || !strings.Contains(out, ";7m") {
		t.Error("mono keeps bold and reverse video")
	}
}

func TestColorThemesColorTheVerdicts(t *testing.T) {
	for _, name := range []string{"ansi", "dark", "light", "contrast"} {
		m := loaded(t, 100, 30, Options{Theme: ThemeByName(name)})
		out := string(m.View(testNow).ANSI(nil))
		if len(colorParams(out)) == 0 {
			t.Errorf("theme %s writes no colors", name)
		}
		// Every class has a different look in a color theme.
		th := m.Theme()
		seen := map[Style]bool{}
		for c := Class(0); c < numClasses; c++ {
			seen[th.Badge[c]] = true
		}
		if len(seen) != int(numClasses) {
			t.Errorf("theme %s: %d distinct badge styles, want %d", name, len(seen), numClasses)
		}
	}
}

func TestWritePlain(t *testing.T) {
	var b bytes.Buffer
	if err := WritePlain(&b, demoData(), testNow, PlainOptions{Width: 110}); err != nil {
		t.Fatal(err)
	}
	golden(t, "plain-110", b.String())
	if strings.Contains(b.String(), "\x1b") || strings.Contains(b.String(), "▶") {
		t.Error("the plain table has no escape sequences or selection marker")
	}
	b.Reset()
	if err := WritePlain(&b, Data{Device: "laptop"}, testNow, PlainOptions{ASCII: true}); err != nil {
		t.Fatal(err)
	}
	if got, want := b.String(), "0 agents on laptop: 0 mine, 0 other, 0 invalid, 0 untagged\n"; got != want {
		t.Errorf("empty plain table: got %q, want %q", got, want)
	}
}

func TestANSIWritesOnlyChangedRows(t *testing.T) {
	a := NewCanvas(20, 5)
	b := NewCanvas(20, 5)
	a.Put(0, 1, "hello", Plain())
	b.Put(0, 1, "hello", Plain())
	if out := b.ANSI(a); len(out) != 0 {
		t.Errorf("identical canvases write %q", out)
	}
	b.Put(0, 3, "x", Plain().bold())
	out := string(b.ANSI(a))
	if !strings.HasPrefix(out, "\x1b[4;1H") || strings.Count(out, "H") != 1 {
		t.Errorf("one changed row writes one row: %q", out)
	}
	if full := string(b.ANSI(nil)); strings.Count(full, "H") != 5 {
		t.Errorf("a full redraw writes every row: %q", full)
	}
}

func TestWideCharactersTakeTwoCells(t *testing.T) {
	c := NewCanvas(10, 1)
	end := c.Put(0, 0, "日本a", Plain())
	if end != 5 || c.Row(0) != "日本a" {
		t.Errorf("end %d row %q", end, c.Row(0))
	}
	// A wide character that does not fit is not half drawn.
	c = NewCanvas(3, 1)
	c.Put(0, 0, "ab日", Plain())
	if got := c.Row(0); got != "ab" {
		t.Errorf("row %q, want ab", got)
	}
}

func TestEventTimeShowsTheDateForOlderRecords(t *testing.T) {
	p := &painter{now: testNow}
	if got := p.eventTime(testNow.Add(-time.Hour)); got != "11:00:00" {
		t.Errorf("today: %q", got)
	}
	if got := p.eventTime(testNow.Add(-30 * time.Hour)); got != "12-04 06:00" {
		t.Errorf("yesterday: %q", got)
	}
}

// The Pending tab: requests that a require_approval rule holds, the
// approved one after them, and the command that approves each, as text.
func TestGoldenPendingTab(t *testing.T) {
	m := loaded(t, 100, 24, Options{})
	m.Key(R('4'))
	golden(t, "pending-100x24", screen(m))
}

func TestGoldenPendingDetail(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	m.Key(R('4'))
	m.Key(Key{Code: KeyEnter})
	golden(t, "pending-detail-100x30", screen(m))
}

func TestGoldenPendingASCII(t *testing.T) {
	m := loaded(t, 72, 20, Options{ASCII: true})
	m.Key(R('4'))
	golden(t, "pending-72x20-ascii", screen(m))
}

func TestGoldenPendingEmpty(t *testing.T) {
	m := NewModel(Options{Theme: ThemeByName("mono")}, 100, 16)
	d := demoData()
	d.Approvals, d.ApprovalDir = nil, "/home/alice/.local/state/agent-tag/approvals"
	m.Apply(d, nil, testNow)
	m.Key(R('4'))
	golden(t, "pending-empty-100x16", screen(m))
}
