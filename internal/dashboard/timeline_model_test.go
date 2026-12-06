package dashboard

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The windowing, the grouping and the keyboard moves of the timeline are plain functions (web/timelinemodel.js,
// no DOM), so they are tested here under node rather than only by hand in a browser. CI has node; elsewhere the
// test is skipped, and the browser run in the pull request covers it.

const modelHarness = `
const fs = require('fs');
const vm = require('vm');
const src = fs.readFileSync(process.argv[2], 'utf8');
const ctx = { window: {}, console };
vm.createContext(ctx);
vm.runInContext(src, ctx);
const M = ctx.window.AT.timelineModel;
const assert = require('assert');
assert.deepStrictEqual = (a, b, m) => assert.strictEqual(JSON.stringify(a), JSON.stringify(b), m);

function ev(i, kind, extra) {
  return Object.assign({ id: (kind[0]) + i, t: new Date(Date.UTC(2026, 11, 6, 10, 0, 0) + i * 1000).toISOString(), kind, title: kind + ' ' + i }, extra || {});
}

// 10,000 tool calls in one run, plus a few other events: one group, and the window never holds more than a screenful.
const events = [ev(0, 'launch')];
for (let i = 1; i <= 10000; i++) events.push(ev(i, 'tool', { tool: i % 2 ? 'Bash' : 'Read', summary: 'call ' + i, decision: i === 5000 ? 'deny' : 'allow', status: i === 77 ? 'error' : 'ok' }));
events.push(ev(10001, 'gateway', { requests: 3, rejected: 1 }), ev(10002, 'launch'));
let t0 = Date.now();
let rows = M.buildRows(events, new Map(), 10000);
assert.ok(Date.now() - t0 < 1000, 'building the rows of 10,000 events takes under a second');
assert.strictEqual(rows.filter((r) => r.type === 'group').length, 1);
const grp = rows.find((r) => r.type === 'group');
assert.strictEqual(grp.sum.count, 10000);
assert.strictEqual(grp.sum.denied, 1);
assert.strictEqual(grp.sum.failed, 1);
// More than 200 calls start closed, but a group with a refusal or an error starts open.
assert.strictEqual(grp.open, true);
const quiet = events.map((e) => (e.kind === 'tool' ? Object.assign({}, e, { decision: 'allow', status: 'ok' }) : e));
rows = M.buildRows(quiet, new Map(), 10000);
assert.strictEqual(rows.length, 4, 'a quiet group of 10,000 calls is one closed row between the other events');
assert.strictEqual(rows[1].open, false);
rows = M.buildRows(quiet, new Map([[rows[1].id, true]]), 10000);
assert.strictEqual(rows.length, 10004, 'opened: every call is a row under the group');
// A short session opens its groups.
rows = M.buildRows(events.slice(0, 12), new Map(), 11);
assert.strictEqual(rows[1].open, true);
assert.strictEqual(rows.length, 12 + 1);

// The window: a screenful and the overscan, wherever it is in 10,000 rows.
rows = M.buildRows(events, new Map(), 10000);
for (const top of [0, 1234, 200000, 400000]) {
  const [a, b] = M.windowRange(top, 600, 40, rows.length, 6);
  assert.ok(b - a <= 15 + 12 + 2, 'window of ' + (b - a) + ' rows at ' + top);
  assert.ok(a >= 0 && b <= rows.length && a <= b);
}
assert.deepStrictEqual(M.windowRange(0, 600, 40, 0, 6), [0, 0]);
const [last0, last1] = M.windowRange(10 ** 9, 600, 40, rows.length, 6);
assert.strictEqual(last1, rows.length);
assert.ok(last0 <= last1);

// Positions for a screen reader: the level 1 rows count only each other, the calls count within their group.
assert.strictEqual(rows[0].pos, 1);
assert.strictEqual(rows[0].size, rows.filter((r) => r.level === 1).length);
const child = rows.find((r) => r.level === 2);
assert.strictEqual(child.pos, 1);
assert.strictEqual(child.size, 10000);

// Filters.
const f1 = M.filterEvents(events, { kinds: new Set(['gateway']), q: '' });
assert.strictEqual(f1.length, 1);
assert.strictEqual(M.filterEvents(events, { kinds: new Set(), q: 'call 4242' }).length, 1);
assert.strictEqual(M.filterEvents(events, { kinds: new Set(), q: '', attention: false }).length, events.length);
assert.strictEqual(M.filterEvents(events.map((e) => (e.decision === 'deny' ? Object.assign({}, e, { tone: 'bad' }) : e)), { kinds: null, q: '', attention: true }).length, 1);
assert.strictEqual(M.filterEvents(events, { kinds: new Set(['tool']), q: 'bash call 4243' }).length, 1, 'every word has to match');
assert.strictEqual(M.filterEvents(events, { kinds: new Set(['tool']), q: 'read call 4243' }).length, 0, 'every word has to match');

// A call the hook refused for being outside the tool scope, or for a deny rule, counts as refused.
assert.strictEqual(M.summarize([ev(1, 'tool', { decision: 'denied:scope' }), ev(2, 'tool', { decision: 'denied:rule' }), ev(3, 'tool', { decision: 'allow' })]).denied, 2);

// Hostile text is only ever data to the model: it is matched, never interpreted.
assert.strictEqual(M.filterEvents([ev(1, 'tool', { summary: '<img src=x onerror=alert(1)>' })], { kinds: null, q: 'onerror' }).length, 1);

// The keyboard: a tree.
const small = M.buildRows([ev(0, 'launch'), ev(1, 'tool'), ev(2, 'tool'), ev(3, 'tool'), ev(4, 'tool'), ev(5, 'gateway')], new Map([['grp-t1', false]]), 4);
// launch, group (closed), gateway
assert.deepStrictEqual(small.map((r) => r.type), ['event', 'group', 'event']);
let r = M.nav(small, 0, 'ArrowDown', 5);
assert.strictEqual(r.index, 1);
r = M.nav(small, 1, 'ArrowRight', 5);
assert.deepStrictEqual(r, { index: 1, toggle: { id: 'grp-t1', open: true } });
r = M.nav(small, 1, 'Enter', 5);
assert.deepStrictEqual(r.toggle, { id: 'grp-t1', open: true });
r = M.nav(small, 1, 'ArrowLeft', 5);
assert.strictEqual(r.toggle, null, 'a closed group has nothing to close');
const open = M.buildRows([ev(0, 'launch'), ev(1, 'tool'), ev(2, 'tool'), ev(3, 'tool'), ev(4, 'tool'), ev(5, 'gateway')], new Map([['grp-t1', true]]), 4);
assert.strictEqual(open.length, 7);
r = M.nav(open, 1, 'ArrowRight', 5);
assert.deepStrictEqual(r, { index: 2, toggle: null });
r = M.nav(open, 3, 'ArrowLeft', 5);
assert.deepStrictEqual(r, { index: 1, toggle: null }, 'Left from a call goes to its group');
r = M.nav(open, 1, 'ArrowLeft', 5);
assert.deepStrictEqual(r.toggle, { id: 'grp-t1', open: false });
assert.strictEqual(M.nav(open, 0, 'ArrowUp', 5).index, 0);
assert.strictEqual(M.nav(open, 6, 'ArrowDown', 5).index, 6);
assert.strictEqual(M.nav(open, 3, 'Home', 5).index, 0);
assert.strictEqual(M.nav(open, 3, 'End', 5).index, 6);
assert.strictEqual(M.nav(open, 3, 'PageDown', 2).index, 5);
assert.strictEqual(M.nav(open, 3, 'PageUp', 2).index, 1);
assert.strictEqual(M.nav(open, 3, 'x', 2), null);
assert.strictEqual(M.nav([], 0, 'ArrowDown', 2).index, -1);

// A refresh keeps the selected row by its key, and a row that went away is not found.
assert.strictEqual(M.indexOfKey(open, 'g5'), 6);
assert.strictEqual(M.indexOfKey(open, 'nope'), -1);
assert.strictEqual(M.indexOfKey(open, null), -1);
assert.strictEqual(M.indexAtTime(open, Date.parse(open[3].ev.t)), 3);
assert.strictEqual(M.indexAtTime(open, 0), 0);
assert.strictEqual(M.indexAtTime(open, 9e15), 6);

// Chart buckets add up to what is in the events.
const b = M.buckets(events, events[0].t, events[events.length - 1].t, 60);
assert.strictEqual(b.reduce((n, x) => n + x.tools, 0), 10000);
assert.strictEqual(b.reduce((n, x) => n + x.bad, 0), 2);
assert.strictEqual(b.reduce((n, x) => n + x.requests, 0), 3);
assert.strictEqual(b.reduce((n, x) => n + x.rejected, 0), 1);
assert.strictEqual(b.reduce((n, x) => n + x.marks.length, 0), 2);
assert.strictEqual(M.offset(61000), '+1:01');
assert.strictEqual(M.offset(3661000), '+1:01:01');
assert.strictEqual(M.duration(500), 'under a second');
assert.strictEqual(M.duration(125000), '2m 5s');
console.log('ok');
`

func TestTimelineModelRunsUnderNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("node is not installed: the timeline model cannot be tested")
		}
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	harness := filepath.Join(dir, "harness.js")
	if err := os.WriteFile(harness, []byte(modelHarness), 0o600); err != nil {
		t.Fatal(err)
	}
	model := filepath.Join(dir, "timelinemodel.js")
	if err := os.WriteFile(model, []byte(webFiles(t)["timelinemodel.js"]), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.CommandContext(t.Context(), node, harness, model).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "ok") {
		t.Errorf("unexpected output %q", out)
	}
}

func TestTimelineStylesUseOnlyTokensForColour(t *testing.T) {
	css := webFiles(t)["timeline.css"]
	light, _ := tokens(t)
	for _, m := range regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(|\boklch\(|\blab\(`).FindAllString(css, -1) {
		t.Errorf("timeline.css has the colour literal %q: use a token of app.css so the contrast holds in both themes", m)
	}
	for _, m := range regexp.MustCompile(`var\(--([a-z0-9-]+)`).FindAllStringSubmatch(css, -1) {
		if _, ok := light[m[1]]; !ok && !strings.HasPrefix(m[1], "sp-") && !strings.HasPrefix(m[1], "fs-") && !strings.Contains("sans mono gap radius radius-sm kc tl-row focus", m[1]) {
			t.Errorf("timeline.css uses --%s, which app.css does not define as a colour", m[1])
		}
	}
}

// The marks of the timeline sit on the surface, on the selected row and on the hover colour: every kind of event
// keeps 3:1 against each, in both themes, and the text on the selected row keeps 4.5:1.
func TestTimelineMarksReachTheContrastOfTheTokens(t *testing.T) {
	light, dark := tokens(t)
	for name, theme := range map[string]map[string]string{"light": light, "dark": dark} {
		for _, bg := range []string{"surface", "accent-soft", "row-hover", "surface-2"} {
			for _, fg := range []string{"accent", "verified-bar", "other-bar", "neutral-bar", "mine-bar", "invalid-bar", "untagged-bar"} {
				if fg == "accent" && bg == "accent-soft" {
					continue // the selected row keeps its own accent bar, which is not the dot
				}
				if r := ratio(theme[fg], theme[bg]); r < 3 {
					t.Errorf("%s: --%s on --%s is %.2f:1, want 3:1", name, fg, bg, r)
				}
			}
		}
		for _, fg := range []string{"text", "muted"} {
			if r := ratio(theme[fg], theme["accent-soft"]); r < 4.5 {
				t.Errorf("%s: --%s on the selected row is %.2f:1, want 4.5:1", name, fg, r)
			}
		}
	}
}
