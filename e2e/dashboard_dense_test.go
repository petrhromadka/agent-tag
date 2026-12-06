package e2e

// The dense-log checks of the dashboard (docs/dashboard.md#dense-logs): a real Chrome at 1280x900 loads a gateway
// log of 1,200 requests and checks what a person sees: the first 25 rows of the table in compact mode, its header
// staying while the page scrolls, the Overview asking for the log's totals and not its requests, the timeline's
// first event above the fold with sources missing, a column with nothing in it left out, and a time zone on the
// hover text of every absolute time.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// denseGatewayLog writes n requests, the newest a moment ago, with paths, agents, verdicts and refusals. With
// bare it leaves out the paths and the tags, as a log of a gateway that did not name them does.
func denseGatewayLog(t *testing.T, path string, n int, bare bool) {
	t.Helper()
	var b strings.Builder
	now := time.Now().UTC()
	agents := []struct{ agent, owner, tag, launch string }{
		{"release-bot", "Platform team", "agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000001", "1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a"},
		{"code-review", "Platform team", "agt2_56475aa75463474c0285df5dbf2bcab7_0000000000000002", "2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b"},
		{"data-sync", "Data team", "agt2_9a8b7c6d5e4f30211234567890abcdef_0000000000000003", "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c"},
	}
	for i := range n {
		a := agents[i%len(agents)]
		rec := map[string]any{
			"v": 1, "time": now.Add(-time.Duration(n-i) * 2 * time.Second).Format(time.RFC3339Nano), "gateway": "gw-1.example.com", "mode": "require",
			"method": "POST", "remote": "10.0.0.7:51200", "host": "build-1.example.com", "request_bytes": 300 + i%9000, "response_bytes": 900 + i%40000, "duration_ms": 80 + i%2400,
		}
		switch {
		case i%9 == 4:
			rec["decision"], rec["status"], rec["verdict"], rec["reason"], rec["deny_reason"] = "rejected", 401, "claim-invalid", "expired", "untagged"
		case i%25 == 7:
			rec["decision"], rec["status"], rec["verdict"], rec["deny_reason"] = "error", 502, "none", "upstream-error"
		default:
			rec["decision"], rec["status"], rec["verdict"] = "forwarded", 200, "verified"
		}
		if bare {
			delete(rec, "method")
		} else {
			rec["path"], rec["upstream"] = "/anthropic/v1/messages", "https://api.anthropic.com"
			rec["agent"], rec["owner"], rec["tag_id"], rec["launch_id"] = a.agent, a.owner, a.tag, a.launch
		}
		line, err := json.Marshal(rec)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// gotoRoute opens a page of the dashboard and waits until it has its data.
func gotoRoute(b *browser, route string) {
	b.t.Helper()
	b.eval(fmt.Sprintf(`location.hash = %q`, "#/"+route))
	time.Sleep(120 * time.Millisecond)
	b.until("the page "+route, `!document.querySelector('[aria-busy="true"]') && document.querySelector('main h1')`)
	time.Sleep(200 * time.Millisecond)
}

func TestDashboardDenseLogs(t *testing.T) {
	bin := buildBinary(t)
	b := startBrowser(t)
	gw := filepath.Join(t.TempDir(), "gateway.jsonl")
	denseGatewayLog(t, gw, 1200, false)
	addr, token, launch := layoutDemoWith(t, bin, gw)
	b.viewport(1280, 900)
	b.navigate("http://" + addr + "/?token=" + token)
	b.until("the dashboard to load", `document.readyState === 'complete' && document.querySelector('main h1')`)
	b.eval(`localStorage.removeItem('agent-tag.density')`)

	t.Run("the Overview asks for the totals of the gateway log", func(t *testing.T) {
		// The Overview polls every five seconds: wait for one poll and read what it asked for.
		gotoRoute(b, "overview")
		b.eval(`performance.clearResourceTimings()`)
		time.Sleep(6 * time.Second)
		urls := b.eval(`JSON.stringify(performance.getEntriesByType('resource').map((e) => new URL(e.name).pathname + new URL(e.name).search).filter((u) => u.startsWith('/api/')))`)
		var got []string
		if err := json.Unmarshal([]byte(urls), &got); err != nil {
			t.Fatal(err)
		}
		var summary bool
		for _, u := range got {
			summary = summary || u == "/api/gateway?summary=1"
			if u == "/api/gateway" {
				t.Errorf("a refresh of the Overview asked for the whole gateway log: %v", got)
			}
		}
		if !summary {
			t.Errorf("a refresh of the Overview did not ask for the totals of the gateway log: %v", got)
		}
	})

	t.Run("the first 25 requests fit a window in compact mode and the header stays", func(t *testing.T) {
		gotoRoute(b, "gateway")
		b.until("the request table", `document.querySelectorAll('.gw-requests tbody tr').length >= 100`)
		if got := b.eval(`document.documentElement.dataset.density`); got != "comfortable" {
			t.Errorf("density starts as %s, want comfortable", got)
		}
		comfortable := b.eval(`Math.round(document.querySelector('.gw-requests tbody tr').getBoundingClientRect().height)`)
		b.eval(`document.querySelector('.density-btn[data-density="compact"]').click()`)
		time.Sleep(150 * time.Millisecond)
		if got := b.eval(`localStorage.getItem('agent-tag.density')`); got != "compact" {
			t.Errorf("the choice is not kept: %s", got)
		}
		// Scroll to the table: its header at the top of the window.
		b.eval(`window.scrollTo(0, document.querySelector('.gw-requests table').getBoundingClientRect().top + scrollY)`)
		time.Sleep(150 * time.Millisecond)
		var r struct {
			Visible, Total int
			RowH           float64
			Head           float64
			Cols           []string
		}
		out := b.eval(`(() => {
			const rows = [...document.querySelectorAll('.gw-requests tbody tr:not(.detail)')];
			const vis = rows.filter((x) => { const q = x.getBoundingClientRect(); return q.top >= 0 && q.bottom <= innerHeight; }).length;
			return JSON.stringify({ Visible: vis, Total: rows.length, RowH: rows[0].getBoundingClientRect().height,
				Head: document.querySelector('.gw-requests thead th').getBoundingClientRect().top, Cols: [...document.querySelectorAll('.gw-requests thead th')].map((x) => x.textContent.trim()) });
		})()`)
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		b.screenshot("dense-gateway-compact")
		if r.Visible < 25 {
			t.Errorf("compact: %d rows fit a 1280x900 window (rows are %.0f px, comfortable rows were %s px), want at least 25", r.Visible, r.RowH, comfortable)
		}
		// The header stays at the top while the rows scroll under it.
		b.eval(`window.scrollBy(0, 1500)`)
		time.Sleep(150 * time.Millisecond)
		head := b.eval(`(() => { const th = document.querySelector('.gw-requests thead th'); const q = th.getBoundingClientRect(); return JSON.stringify({ top: q.top, shown: q.bottom > 0 && q.top < 40, y: scrollY }); })()`)
		if !strings.Contains(head, `"shown":true`) {
			t.Errorf("the table header scrolled away: %s", head)
		}
		b.eval(`document.querySelector('.density-btn[data-density="comfortable"]').click()`)
	})

	t.Run("a column with nothing in it is left out", func(t *testing.T) {
		bare := filepath.Join(t.TempDir(), "gateway.jsonl")
		denseGatewayLog(t, bare, 200, true)
		e := newEnv(t, bin)
		addr2, token2 := serveDashboard(t, e, "--gateway-log", bare)
		b.navigate("http://" + addr2 + "/?token=" + token2 + "#/gateway")
		b.until("the request table", `document.querySelectorAll('.gw-requests tbody tr').length > 0`)
		cols := b.eval(`[...document.querySelectorAll('.gw-requests thead th')].map((x) => x.textContent.trim()).join(',')`)
		for _, gone := range []string{"Agent", "Request"} {
			if strings.Contains(cols, gone) {
				t.Errorf("columns %q: %s has nothing in it and should not be shown", cols, gone)
			}
		}
		if !strings.Contains(cols, "Decision") || !strings.Contains(cols, "Time") || !strings.Contains(cols, "Verdict") {
			t.Errorf("columns %q lack Decision, Time or Verdict", cols)
		}
		if note := b.eval(`document.querySelector('.gw-requests .gw-note:not([hidden])') ? document.querySelector('.gw-requests .gw-note:not([hidden])').textContent : ''`); !strings.Contains(note, "Request") {
			t.Errorf("the page does not say which columns it left out: %q", note)
		}
		b.navigate("http://" + addr + "/?token=" + token)
		b.until("the dashboard to load", `document.readyState === 'complete' && document.querySelector('main h1')`)
	})

	t.Run("the first event of a timeline is above the fold when sources are missing", func(t *testing.T) {
		gotoRoute(b, "agent/"+launch)
		b.until("the events", `document.querySelector('.tl-row')`)
		out := b.eval(`(() => {
			const missing = [...document.querySelectorAll('.tl-chip-src[data-state="missing"]')].length;
			const row = document.querySelector('.tl-row').getBoundingClientRect();
			return JSON.stringify({ missing, bottom: row.bottom, top: row.top, h: innerHeight, cards: document.querySelectorAll('.tl-miss').length });
		})()`)
		var r struct {
			Missing, Cards int
			Top, Bottom, H float64
		}
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Fatal(err)
		}
		b.screenshot("dense-timeline")
		if r.Missing < 3 {
			t.Fatalf("the demo has %d sources not recorded, want 3 or more for this check", r.Missing)
		}
		if r.Bottom > r.H {
			t.Errorf("with %d sources not recorded the first event ends at %.0f px, below the %.0f px window", r.Missing, r.Bottom, r.H)
		}
		if r.Cards != 0 {
			t.Errorf("%d teaching cards are open before anyone asked", r.Cards)
		}
		// A press on a missing source opens how to record it; another closes it.
		b.eval(`document.querySelector('.tl-src-btn').click()`)
		if got := b.eval(`document.querySelectorAll('.tl-miss').length`); got != "1" {
			t.Errorf("a press on a source opened %s cards, want 1", got)
		}
		if got := b.eval(`document.querySelector('.tl-src-btn').getAttribute('aria-expanded')`); got != "true" {
			t.Errorf("aria-expanded = %s, want true", got)
		}
	})

	t.Run("every absolute time says its time zone on hover", func(t *testing.T) {
		for _, route := range []string{"overview", "agents", "tags", "launches", "approvals", "report", "gateway", "fleet", "hosts", "changes", "agent/" + launch} {
			gotoRoute(b, route)
			bad := b.eval(`[...document.querySelectorAll('main time')].filter((x) => !/ UTC/.test(x.title || '')).map((x) => x.textContent).join(' | ')`)
			if bad != "" {
				t.Errorf("%s: times with no zone on hover: %s", route, bad)
			}
		}
	})
}
