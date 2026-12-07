package e2e

// The plain-word checks of the dashboard (docs/dashboard.md#words-and-components): a real Chrome loads every page of
// a dashboard with data and reads what a person reads. No reason, finding or verdict code stands in the text of a
// page (it is a tooltip, or inside a <code>), every list page has the same filter bar, the Launch log chart picks
// its bin from the data, and the Overview with two requests waiting fits its cards in two screens.

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/ui"
)

// codeWords are the codes of internal/ui that no sentence uses on its own: the ones with a hyphen or a colon.
func codeWords() []string {
	var out []string
	add := func(code string) {
		// "auto-approve" is a finding code and also a flag that sentences name
		if strings.ContainsAny(code, "-:") && code != "auto-approve" {
			out = append(out, code)
		}
	}
	for _, r := range ui.Reasons {
		add(r.Code)
	}
	for _, f := range ui.Findings {
		add(f.Code)
	}
	add("claim-invalid")
	add("other-owner")
	return out
}

// readableJS returns the text a person reads on the page: text nodes outside a <code>, <pre>, <kbd>, <script> and
// <style>, plus the aria-label, placeholder and alt attributes and the options of the selects. (A title attribute is a
// tooltip, and is where a code may stand.)
const readableJS = `(() => {
  const out = [];
  const skip = new Set(['CODE', 'PRE', 'KBD', 'SCRIPT', 'STYLE', 'NOSCRIPT']);
  const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  for (let n = w.nextNode(); n; n = w.nextNode()) {
    let el = n.parentElement, skipIt = false;
    for (; el && el !== document.body; el = el.parentElement) if (skip.has(el.tagName)) { skipIt = true; break; }
    if (!skipIt && n.textContent.trim()) out.push(n.textContent.trim());
  }
  for (const el of document.querySelectorAll('[aria-label], [placeholder], [alt]')) {
    if (el.closest('code, pre')) continue;
    for (const a of ['aria-label', 'placeholder', 'alt']) if (el.getAttribute(a)) out.push(el.getAttribute(a));
  }
  return JSON.stringify(out);
})()`

func TestDashboardWords(t *testing.T) {
	bin := buildBinary(t)
	b := startBrowser(t)
	gwlog := filepath.Join(t.TempDir(), "gateway.jsonl")
	denseGatewayLog(t, gwlog, 300, false)
	addr, token, launch := layoutDemoWith(t, bin, gwlog)
	b.viewport(1280, 900)
	b.navigate("http://" + addr + "/?token=" + token)
	b.until("the dashboard to load", `document.readyState === 'complete' && document.querySelector('main h1')`)

	// The scan has a claim that fails (the fake launcher of the demo) and a revoked tag: their reasons are on the pages.
	words := codeWords()
	routes := []string{"overview", "agents", "tags", "launches", "approvals", "report", "gateway", "fleet", "hosts", "changes", "agent/" + launch}
	if k := b.eval(`(async () => { const s = await (await fetch('/api/scan')).json(); const a = (s.agents || [])[0]; return a ? '#/agent?k=' + encodeURIComponent(AT.agentKey(a)) : '' })()`); k != "" {
		routes = append(routes, k)
	}
	for _, route := range routes {
		hash := route
		if !strings.HasPrefix(hash, "#") {
			hash = "#/" + hash
		}
		b.eval(fmt.Sprintf(`location.hash = %q`, hash))
		time.Sleep(150 * time.Millisecond)
		b.until("the page "+route, `!document.querySelector('[aria-busy="true"]') && document.querySelector('main h1')`)
		time.Sleep(200 * time.Millisecond)
		// open what opens: the detail of every row that has one
		b.eval(`[...document.querySelectorAll('button.expand, [aria-expanded="false"].l-rowbtn, .gw-more')].slice(0, 12).forEach((e) => e.click())`)
		time.Sleep(150 * time.Millisecond)
		var texts []string
		if err := json.Unmarshal([]byte(b.eval(readableJS)), &texts); err != nil {
			t.Fatal(err)
		}
		page := strings.Join(texts, " | ")
		for _, w := range words {
			// a word in a longer hyphenated word is not the code ("claim-invalid-x"); the code stands between spaces or punctuation
			re := regexp.MustCompile(`(^|[^\w-])` + regexp.QuoteMeta(w) + `($|[^\w-])`)
			if loc := re.FindStringIndex(page); loc != nil {
				t.Errorf("%s: the code %q is in the text of the page, outside a <code> and a tooltip: ...%s...", route, w, page[max(0, loc[0]-60):min(len(page), loc[1]+60)])
			}
		}
		if len(texts) < 5 {
			t.Errorf("%s: only %d text nodes were read: the page did not load", route, len(texts))
		}
	}

	// The reasons that do show are words, and the code is the tooltip.
	b.eval(`location.hash = '#/report'`)
	time.Sleep(300 * time.Millisecond)
	b.until("the report", `!document.querySelector('[aria-busy="true"]') && document.querySelector('main h1')`)
	if got := b.eval(`[...document.querySelectorAll('[title]')].filter((e) => /launcher-not-genuine/.test(e.title) && /genuine launcher/i.test(e.textContent)).length`); got == "0" {
		t.Error("the Reconcile page has no chip that says \"Not a genuine launcher\" with the code as its tooltip")
	}
}

func TestDashboardFilterBar(t *testing.T) {
	bin := buildBinary(t)
	b := startBrowser(t)
	addr, token, launch := layoutDemo(t, bin)
	b.viewport(1280, 900)
	b.navigate("http://" + addr + "/?token=" + token)
	b.until("the dashboard to load", `document.readyState === 'complete' && document.querySelector('main h1')`)

	type bar struct {
		Left, SearchLeft, SearchTop float64
		Rows                        int
		Chips, Selects              int
		LabelCase                   string
		Count, Clear                bool
		FirstRow                    string
	}
	const probe = `(() => {
	  const f = document.querySelector('main .fbar');
	  if (!f) return JSON.stringify({ rows: 0 });
	  const r = f.getBoundingClientRect(), s = f.querySelector('.fbar-main .search').getBoundingClientRect();
	  const lab = f.querySelector('.f-sel label');
	  return JSON.stringify({ left: r.left, searchLeft: s.left, searchTop: s.top - r.top, rows: f.querySelectorAll('.fbar-row').length,
	    chips: f.querySelectorAll('.f-chips .chip').length, selects: f.querySelectorAll('.fbar-main .f-sel select').length,
	    labelCase: lab ? getComputedStyle(lab).textTransform : 'none', count: !!f.querySelector('.fbar-foot .count'), clear: !!f.querySelector('.fbar-foot .f-clear'),
	    firstRow: f.firstElementChild.className });
	})()`
	var first *bar
	for _, route := range []string{"agents", "tags", "launches", "hosts", "gateway"} {
		b.eval(fmt.Sprintf(`location.hash = '#/%s'`, route))
		time.Sleep(200 * time.Millisecond)
		b.until("the page "+route, `!document.querySelector('[aria-busy="true"]') && document.querySelector('main .fbar')`)
		time.Sleep(200 * time.Millisecond)
		var got bar
		if err := json.Unmarshal([]byte(b.eval(probe)), &got); err != nil {
			t.Fatal(err)
		}
		b.screenshot("filterbar-" + route)
		if got.Rows < 2 || got.FirstRow != "fbar-row fbar-main" || !got.Count || got.LabelCase != "none" {
			t.Errorf("%s: the filter bar is not the shared component: %+v", route, got)
		}
		if first == nil {
			first = &got
			continue
		}
		// the same component starts in the same place on every page: the same left edge, the search box first in its row
		if got.Left != first.Left || got.SearchLeft != first.SearchLeft {
			t.Errorf("%s: the bar starts at %v and its search box at %v, the Agents bar at %v and %v", route, got.Left, got.SearchLeft, first.Left, first.SearchLeft)
		}
	}

	// A filter turns "Clear filters" on, and it turns it off again.
	b.eval(`location.hash = '#/hosts'`)
	b.until("the hosts", `document.querySelector('main .fbar .chip')`)
	b.eval(`document.querySelector('main .fbar .f-chips .chip:nth-child(3)').click()`)
	time.Sleep(150 * time.Millisecond)
	if got := b.eval(`document.querySelector('main .fbar .f-clear').hidden`); got != "false" {
		t.Errorf("a chip is pressed on Hosts and Clear filters is hidden (%s)", got)
	}
	b.eval(`document.querySelector('main .fbar .f-clear').click()`)
	time.Sleep(150 * time.Millisecond)
	if got := b.eval(`document.querySelector('main .fbar .f-clear').hidden`); got != "true" {
		t.Errorf("Clear filters did not clear (%s)", got)
	}

	// The old names of the pages still open them.
	for alias, h1 := range map[string]string{"log": "Launch log", "launch-log": "Launch log", "pending": "Approvals", "reconcile": "Reconcile report"} {
		b.eval(fmt.Sprintf(`location.hash = '#/%s'`, alias))
		time.Sleep(200 * time.Millisecond)
		if got := b.eval(`document.querySelector('main h1') && document.querySelector('main h1').textContent`); got != h1 {
			t.Errorf("#/%s shows %q, want %q", alias, got, h1)
		}
	}
	// #/activity/<launch id> is the timeline that #/agent/<launch id> is
	b.eval(`location.hash = '#/agent/` + launch + `'`)
	time.Sleep(300 * time.Millisecond)
	want := b.eval(`document.querySelector('main h1').textContent`)
	b.eval(`location.hash = '#/activity/` + launch + `'`)
	time.Sleep(300 * time.Millisecond)
	if got := b.eval(`document.querySelector('main h1').textContent`); got != want || want == "" {
		t.Errorf("#/activity/<launch> shows %q, #/agent/<launch> shows %q", got, want)
	}
}

// The Launch log chart: two minutes of launches are not one block of 15 minutes.
func TestLaunchLogChartBinFollowsTheData(t *testing.T) {
	bin := buildBinary(t)
	b := startBrowser(t)
	addr, token, _ := layoutDemo(t, bin)
	b.viewport(1280, 900)
	b.navigate("http://" + addr + "/#/launches?token=" + token)
	b.navigate("http://" + addr + "/?token=" + token)
	b.until("the dashboard to load", `document.readyState === 'complete' && document.querySelector('main h1')`)
	b.eval(`location.hash = '#/launches'`)
	b.until("the launch log", `document.querySelector('.l-strip svg')`)
	// the demo's launches are minutes old: the bars are narrower than a tenth of the chart
	bars := b.eval(`document.querySelectorAll('.l-strip svg g').length + '/' + document.querySelectorAll('.l-strip svg').length`)
	wide := b.eval(`(() => { const svg = document.querySelector('.l-strip svg'); const vb = svg.viewBox.baseVal; return String(vb.width / 10) })()`)
	if n := atoiOr(wide, 0); n < 24 {
		t.Errorf("the chart has %d bins for a few minutes of launches (bars: %s): the bin was not chosen from the data span", n, bars)
	}
	if got := b.eval(`document.querySelector('.l-summary').textContent`); !strings.Contains(got, "Busiest") || strings.Contains(got, "Busiest 15 minutes") {
		t.Errorf("the summary under the chart: %q", got)
	}
}

// With two requests waiting, the Overview shows what needs attention, the launches and the three source cards in two
// screens of 1280x900, and the approvals card lists the requests that wait, not the ones that were answered.
func TestOverviewFitsTwoScreens(t *testing.T) {
	bin := buildBinary(t)
	b := startBrowser(t)
	addr, token, _ := layoutDemo(t, bin)
	b.viewport(1280, 900)
	b.navigate("http://" + addr + "/?token=" + token)
	b.until("the overview", `document.readyState === 'complete' && document.querySelector('.ov-src') && document.querySelector('.ap-row')`)
	time.Sleep(400 * time.Millisecond)
	b.screenshot("overview-two-screens")
	if got := b.eval(`document.querySelectorAll('.ov-appr .ap-row[data-state="approved"]').length`); got != "0" {
		t.Errorf("the approvals card of the Overview lists %s approved requests: it lists what waits", got)
	}
	if got := b.eval(`document.querySelectorAll('.ov-appr .ap-row').length`); got == "0" {
		t.Error("the approvals card of the Overview has no waiting request")
	}
	if got := b.eval(`document.querySelectorAll('.ov-appr .cmd').length`); got != "0" {
		t.Errorf("the approvals card of the Overview has %s command blocks: the Approvals page has them, the card has a copy button", got)
	}
	bottom := b.eval(`(() => { const c = [...document.querySelectorAll('.ov-src')].pop(); return String(Math.round(c.getBoundingClientRect().bottom + scrollY)) })()`)
	if n := atoiOr(bottom, 99999); n > 2*900 {
		t.Errorf("the last source card ends at %d px: it should end within two screens of 900 px", n)
	}
	// no verdict with nothing in it in the legend of the agent map
	if got := b.eval(`[...document.querySelectorAll('.ov-legend li')].filter((li) => /\b0$/.test(li.textContent.trim())).length`); got != "0" {
		t.Errorf("the legend of the agent map lists %s verdicts with no agent", got)
	}
}

func atoiOr(s string, def int) int {
	var n int
	if _, err := fmt.Sscanf(strings.Trim(s, `"`), "%d", &n); err != nil {
		return def
	}
	return n
}
