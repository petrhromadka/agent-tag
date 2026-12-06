package e2e

// The layout check of the dashboard (docs/dashboard.md#layout): a real Chrome loads every page of a
// dashboard with data and of one on an account that never ran agent-tag, at 1280x900, 390x844 and 320x640,
// and nothing may be wider than the window. The check itself is testdata/overflow.js.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/approval"
	"github.com/petrhromadka/agent-tag/internal/fleet/synth"
)

var layoutViewports = []struct{ w, h int }{{1280, 900}, {390, 844}, {320, 640}}

// serveDashboard starts 'agent-tag dashboard' on a free port with the given flags and returns the
// address and the access token. It stops with the test.
func serveDashboard(t *testing.T, e *env, args ...string) (addr, token string) {
	t.Helper()
	c := e.cmd(append([]string{"dashboard", "--listen", "127.0.0.1:0"}, args...)...)
	out, errb := &lockedBuffer{}, &lockedBuffer{}
	c.Stdout, c.Stderr = out, errb
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = c.Wait(); close(exited) }()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = c.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("dashboard stdout:\n%s\nstderr:\n%s", out.String(), errb.String())
		}
	})
	var link string
	waitFor(t, "the dashboard to print its URL", func() bool {
		if m := regexp.MustCompile(`Open\s+(http://\S+)`).FindStringSubmatch(out.String()); m != nil {
			link = m[1]
			return true
		}
		select {
		case <-exited:
			t.Fatalf("the dashboard exited before printing a URL\nstdout: %s\nstderr: %s", out.String(), errb.String())
		default:
		}
		return false
	})
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host, u.Query().Get("token")
}

// layoutDemo is an account with everything the pages show: agents that run under tags and without,
// a revoked tag, a reconcile report and a gateway log, a fleet of hosts with their history, tool calls
// of a launch that a require_approval rule holds, and so approvals waiting.
func layoutDemo(t *testing.T, bin string) (addr, token, launch string) {
	t.Helper()
	return layoutDemoWith(t, bin, "")
}

// layoutDemoWith is layoutDemo with a gateway log of the caller's (a path; "" keeps the small one of the
// reconcile tests).
func layoutDemoWith(t *testing.T, bin, gatewayLog string) (addr, token, launch string) {
	t.Helper()
	e := newEnv(t, bin)
	e.keygen()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	claude := fakeAgent(t, "claude")
	id, _ := e.issue("--kind", "claude-code", "--purpose", "layout e2e", "--ttl", "1h", "--this-user", "--exe-file", claude, "--host", host, "--launch", "run")
	revoked, _ := e.issue("--kind", "custom", "--purpose", "to be revoked", "--ttl", "1h")
	e.mustDo("revoke", revoked, "--reason", "key leaked")
	fake := buildStub(t, "fake", "agent-tag")
	s := newStubs(t)
	s.start("mine", e.cmd("run", "--tag", id, "--", claude))
	s.start("untagged", detached(fake, claude))

	// Tool calls under a launch of their own, some of them held for a person.
	e.mustDo("keygen", "--approver")
	writeFile(t, filepath.Join(e.home, approval.PolicyFileName), approvalPolicyDoc)
	e.extra = []string{approval.EnvDir + "=" + filepath.Join(t.TempDir(), "approvals")}
	agent := selfExe(t)
	tool, _ := e.issue("--kind", "claude-code", "--purpose", "layout e2e tools", "--ttl", "1h", "--this-user", "--exe-file", agent, "--host", host, "--launch", "run")
	hook := func(event, input string) hookSpec {
		return hookSpec{Args: []string{bin, "hook", event, "--agent", "claude-code"}, Input: input}
	}
	call := func(i int, command string) (string, string) {
		in := fmt.Sprintf(`{"session_id":"s","cwd":"/work","tool_name":"Bash","tool_input":{"command":%q},"tool_use_id":"toolu_%d"}`, command, i)
		return in, strings.Replace(in, `"tool_input"`, `"tool_response":{"stdout":"ok","stderr":""},"tool_input"`, 1)
	}
	var specs []hookSpec
	for i := range 40 {
		pre, post := call(i, fmt.Sprintf("go test ./pkg%d/...", i))
		specs = append(specs, hook("PreToolUse", pre), hook("PostToolUse", post))
	}
	for i, command := range []string{
		"git push origin main",
		"cd /srv/app && git push --force-with-lease origin refs/heads/feature/a-branch-with-a-very-long-name-that-keeps-going-and-going",
	} {
		pre, _ := call(100+i, command)
		specs = append(specs, hook("PreToolUse", pre))
	}
	specs = append(specs, hook("PreToolUse", `{"session_id":"s","cwd":"/work","tool_name":"mcp__prod-db__query","tool_input":{"sql":"select 1"},"tool_use_id":"toolu_200"}`))
	enc, err := json.Marshal(specs)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	stop := filepath.Join(dir, "stop")
	writeFile(t, stop, "")
	e.extra = append(e.extra, helperEnv+"=hook", "E2E_HOOKS="+string(enc), "E2E_OUT="+filepath.Join(dir, "hooks.json"), "E2E_STOP="+stop)
	e.mustDo("run", "--tag", tool, "--", agent)
	for _, r := range e.launchLog() {
		if r.Event == "start" && r.TagID == tool {
			launch = r.LaunchID
		}
	}
	if launch == "" {
		t.Fatal("no launch of the tool-calling agent in the launch log")
	}
	e.extra = e.extra[:1] // the approvals directory only: the dashboard reads it

	// One of the three is approved (the seeded policy and one approval of docs/approvals.md): the pages
	// then show a request that waits and one that is approved side by side.
	var rep hookReport
	if err := json.Unmarshal(readFile(t, filepath.Join(dir, "hooks.json")), &rep); err != nil {
		t.Fatal(err)
	}
	if first := 2 * 40; len(rep.Results) > first {
		if rid := requestID.FindString(rep.Results[first].Stderr); rid != "" {
			e.mustDo("approve", rid, "--ttl", "2h", "--yes")
		} else {
			t.Fatalf("the first held call printed no request id:\n%s", rep.Results[first].Stderr)
		}
	}

	data := t.TempDir()
	report, gwlog := filepath.Join(data, "report.json"), filepath.Join(data, "gateway.jsonl")
	copyFile(t, filepath.Join("..", "internal", "reconcile", "testdata", "events.golden.json"), report)
	copyFile(t, filepath.Join("..", "internal", "reconcile", "testdata", "gateway.jsonl"), gwlog)
	if gatewayLog != "" {
		copyFile(t, gatewayLog, gwlog)
	}
	fleetDir := filepath.Join(data, "fleet")
	if err := synth.Generate(fleetDir, synth.Config{Hosts: 14, Days: 10, Seed: 1, Gateway: true}); err != nil {
		t.Fatal(err)
	}
	addr, token = serveDashboard(t, e, "--report", report, "--gateway-log", gwlog, "--fleet", fleetDir)
	return addr, token, launch
}

type layoutResult struct {
	VW          int      `json:"vw"`
	ScrollWidth int      `json:"scrollWidth"`
	Offenders   []string `json:"offenders"`
	N           int      `json:"n"`
}

// TestDashboardLayout loads every route at three window sizes and fails when the page is wider than
// the window, or an element ends past the window or past its card outside a box that scrolls.
// Besides, a command wraps (never scrolls) and the timeline's list shows its last row or says there
// is more below.
func TestDashboardLayout(t *testing.T) {
	bin := buildBinary(t)
	check, err := os.ReadFile(filepath.Join("testdata", "overflow.js"))
	if err != nil {
		t.Fatal(err)
	}
	b := startBrowser(t)

	addr, token, launch := layoutDemo(t, bin)
	empty := newEnv(t, bin)
	emptyAddr, emptyToken := serveDashboard(t, empty, "--fleet", t.TempDir())

	for _, d := range []struct {
		name, addr, token string
		full              bool
	}{{"demo", addr, token, true}, {"empty account", emptyAddr, emptyToken, false}} {
		routes := []string{"overview", "agents", "tags", "launches", "approvals", "report", "gateway", "fleet", "hosts", "changes"}
		if d.full {
			routes = append(routes, "agent/"+launch)
		}
		for _, vp := range layoutViewports {
			b.viewport(vp.w, vp.h)
			b.navigate("http://" + d.addr + "/?token=" + d.token)
			b.until("the dashboard to load", `document.readyState === 'complete' && document.querySelector('main h1')`)
			extra := routes
			if d.full {
				// the page of one agent and of one host: their addresses are in the data
				if k := b.eval(`(async () => { const s = await (await fetch('/api/scan')).json(); const a = (s.agents || [])[0]; return a ? '#/agent?k=' + encodeURIComponent(AT.agentKey(a)) : '' })()`); k != "" {
					extra = append(append([]string{}, routes...), k)
				}
				if k := b.eval(`(async () => { await new Promise((r) => { location.hash = '#/hosts'; setTimeout(r, 400) }); const a = document.querySelector('.fl-host a'); return a ? a.getAttribute('href') : '' })()`); k != "" {
					extra = append(extra, k)
				}
			}
			for _, route := range extra {
				name := fmt.Sprintf("%s %dx%d %s", d.name, vp.w, vp.h, route)
				hash := route
				if !strings.HasPrefix(hash, "#") {
					hash = "#/" + hash
				}
				b.eval(fmt.Sprintf(`location.hash = %q`, hash))
				time.Sleep(120 * time.Millisecond)
				b.until("the page "+name, `!document.querySelector('[aria-busy="true"]') && document.querySelector('main h1')`)
				time.Sleep(150 * time.Millisecond)
				var r layoutResult
				if err := json.Unmarshal([]byte(b.eval(string(check))), &r); err != nil {
					t.Fatal(err)
				}
				if r.ScrollWidth > r.VW || r.N > 0 {
					t.Errorf("%s: the page is %d px wide in a window of %d px; elements past the edge (%d): %s", name, r.ScrollWidth, r.VW, r.N, strings.Join(r.Offenders, "; "))
					b.screenshot("layout-fail-" + name)
				}
				// A command wraps: its text never needs a scroll bar of its own.
				if wide := b.eval(`[...document.querySelectorAll('.cmd > pre')].filter((p) => p.scrollWidth > p.clientWidth + 1).length`); wide != "0" {
					t.Errorf("%s: %s commands scroll sideways instead of wrapping", name, wide)
				}
				if strings.HasPrefix(route, "agent/") {
					// 43 tool calls make a list longer than its box: it says that it goes on
					got := b.eval(`(() => { const s = document.querySelector('.tl-scroll'); if (!s) return 'no list'; if (s.scrollHeight <= s.clientHeight + 1) return 'fits'; return getComputedStyle(s).backgroundImage.includes('radial-gradient') ? 'fades' : 'cut' })()`)
					b.screenshot(fmt.Sprintf("layout-timeline-%dx%d", vp.w, vp.h))
					if got == "no list" || got == "cut" {
						t.Errorf("%s: the timeline list is %s", name, got)
					}
				}
			}
		}
	}
}
