package report

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

var update = flag.Bool("update", false, "rewrite the golden files of testdata from the output")

// goldenReport builds the report of one reconcile golden file (the scenarios
// of internal/reconcile/testdata), at a fixed time.
func goldenReport(t *testing.T, name string) *Report {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "reconcile", "testdata", name+".golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := ReadReconcile(name+".json", data)
	if err != nil {
		t.Fatal(err)
	}
	return Build(Options{Title: "Golden fleet report", Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}, []*reconcile.Report{rep}, []string{name + ".json"}, nil, nil)
}

func checkGolden(t *testing.T, file string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", file)
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (go test ./internal/report -update writes it)", err)
	}
	if !bytes.Equal(want, got) {
		gl, wl := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gl) || i < len(wl); i++ {
			var g, w string
			if i < len(gl) {
				g = gl[i]
			}
			if i < len(wl) {
				w = wl[i]
			}
			if g != w {
				t.Errorf("%s differs at line %d (go test ./internal/report -update accepts the new output after checking it):\n want: %.300s\n  got: %.300s", file, i+1, w, g)
				return
			}
		}
	}
}

// TestGoldenReports: the HTML, Markdown and JSON reports of the reconcile
// scenarios show the threat framework ids, byte for byte. The scenarios hold
// every claim-invalid reason, an untagged agent and the unsafe-mode findings.
func TestGoldenReports(t *testing.T) {
	for _, tc := range []struct {
		name    string
		formats []string
	}{
		{"events", []string{"html", "md", "json"}},
		{"s1ngularity", []string{"md", "json"}},
		{"gateway", []string{"md", "json"}},
	} {
		rep := goldenReport(t, tc.name)
		if len(rep.Frameworks) == 0 {
			t.Fatalf("%s: the report lists no framework ids", tc.name)
		}
		for _, f := range tc.formats {
			var b bytes.Buffer
			var err error
			switch f {
			case "html":
				err = rep.WriteHTML(&b)
			case "md":
				err = rep.WriteMarkdown(&b)
			case "json":
				err = rep.WriteJSON(&b)
			}
			if err != nil {
				t.Fatal(err)
			}
			checkGolden(t, "report-"+tc.name+"."+f+".golden", b.Bytes())
		}
	}
}

// TestReportShowsTheIDs: a claim that fails, an untagged agent and a finding
// show their ids in all three formats, and an old reconcile.json (without the
// members) gets them from the mapping.
func TestReportShowsTheIDs(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "reconcile", "testdata", "events.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Drop every "frameworks" object, as a reconcile.json of agent-tag v44 has none.
	rep, err := ReadReconcile("old.json", data)
	if err != nil {
		t.Fatal(err)
	}
	for i := range rep.Processes {
		rep.Processes[i].Frameworks = nil
	}
	r := Build(Options{Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}, []*reconcile.Report{rep}, []string{"old.json"}, nil, nil)
	var html, md, js bytes.Buffer
	_ = r.WriteHTML(&html)
	_ = r.WriteMarkdown(&md)
	_ = r.WriteJSON(&js)
	for name, text := range map[string]string{"HTML": html.String(), "Markdown": md.String(), "JSON": js.String()} {
		for _, id := range []string{"AML.T0012", "AML.M0026", "ASI03", "NHI1:2025", "LLM03:2025"} {
			if !strings.Contains(text, id) {
				t.Errorf("the %s report lacks %s", name, id)
			}
		}
	}
	if !strings.Contains(html.String(), `id="frameworks"`) || !strings.Contains(html.String(), `href="#frameworks"`) {
		t.Error("the HTML report has no frameworks section or navigation link")
	}
	if strings.Contains(html.String(), `href="http`) {
		t.Error("the HTML report links to the web: it must stay self-contained")
	}
}

// oneLaunchReport is the smallest report with every singular the page writes: one agent on one host, one launch
// with one tool call and one gateway request that was refused. It is built from files whose names are absolute
// paths, as a report of a machine in a home directory is.
func oneLaunchReport() *Report {
	start := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Counts: reconcile.Counts{Agents: 1, Untagged: 1},
		Actions: &reconcile.Actions{}, LLM: &reconcile.LLM{}, Problems: []string{"/home/someone/telemetry/edr.ndjson line 4: not an event"}}
	rep.Processes = append(rep.Processes, reconcile.Row{Device: "build-host-1", PID: 100, Start: start.Format(time.RFC3339), Role: reconcile.RoleAgent,
		Verdict: reconcile.Untagged, Agent: "claude", LaunchID: launchHex(0), Sources: []string{"launchlog"}})
	rep.Actions.Launches = append(rep.Actions.Launches, reconcile.ActionLaunch{LaunchID: launchHex(0), Device: "build-host-1", Calls: 1,
		First: start.Add(5 * time.Second).Format(time.RFC3339), Last: start.Add(5 * time.Second).Format(time.RFC3339)})
	rep.LLM.Launches = append(rep.LLM.Launches, reconcile.LLMLaunch{LaunchID: launchHex(0), Device: "build-host-1", Requests: 1, Rejected: 1,
		First: start.Add(10 * time.Second).Format(time.RFC3339), Last: start.Add(10 * time.Second).Format(time.RFC3339), Verdicts: map[string]int{}})
	return Build(Options{Title: "One launch", Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		Problems: []string{"/home/someone/logs/gateway.jsonl line 2: not a gateway log record"}},
		[]*reconcile.Report{rep}, []string{"/home/someone/telemetry/reconcile.json"}, nil, nil)
}

// TestGoldenOneLaunch: the singular is "1 launch" and "1 tool call", not "1 launches", in the HTML and in the
// Markdown, byte for byte; a traffic report with a refusal says so in its actions instead of "nothing stands out".
func TestGoldenOneLaunch(t *testing.T) {
	rep := oneLaunchReport()
	var html, md bytes.Buffer
	if err := rep.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "report-one-launch.html.golden", html.Bytes())
	checkGolden(t, "report-one-launch.md.golden", md.Bytes())
	for name, text := range map[string]string{"HTML": html.String(), "Markdown": md.String()} {
		for _, bad := range []string{"1 launches", "1 requests", "1 agents", "1 tool calls", ">launches<", ">requests<", ">tool calls<"} {
			if strings.Contains(text, bad) {
				t.Errorf("the %s report says %q", name, bad)
			}
		}
		if !strings.Contains(text, "1 launch") && !strings.Contains(text, ">launch<") {
			t.Errorf("the %s report never says \"1 launch\"", name)
		}
		if !strings.Contains(text, "1 model API request refused by the gateway") {
			t.Errorf("the %s report has no finding for the refused request", name)
		}
		if strings.Contains(text, "Nothing needs action") {
			t.Errorf("the %s report says nothing needs action, with a refusal in the traffic", name)
		}
	}
	if !strings.Contains(html.String(), `data-unit="agent"`) || strings.Contains(html.String(), `data-unit="agents"`) {
		t.Error("the phone layout of the tables says the count of one host's agents in the plural")
	}
}

// TestReportNamesInputsByFileName: a report is sent around, so the HTML and the Markdown name an input by its file
// name, and the paths in the problems too; the JSON keeps the name as it was given.
func TestReportNamesInputsByFileName(t *testing.T) {
	rep := oneLaunchReport()
	var html, md, js bytes.Buffer
	_ = rep.WriteHTML(&html)
	_ = rep.WriteMarkdown(&md)
	_ = rep.WriteJSON(&js)
	for name, text := range map[string]string{"HTML": html.String(), "Markdown": md.String()} {
		for _, bad := range []string{"/home/", "someone", "telemetry/", "logs/"} {
			if strings.Contains(text, bad) {
				t.Errorf("the %s report holds %q of an input path", name, bad)
			}
		}
		for _, want := range []string{"reconcile.json", "gateway.jsonl line 2: not a gateway log record", "edr.ndjson line 4: not an event"} {
			if !strings.Contains(text, want) {
				t.Errorf("the %s report lacks %q", name, want)
			}
		}
	}
	if !strings.Contains(js.String(), "/home/someone/telemetry/reconcile.json") {
		t.Error("the JSON report lost the path of the input")
	}
	for in, want := range map[string]string{
		"/home/me/a.json": "a.json", `C:\Users\me\a.json`: "a.json", "a.json": "a.json", "dir/a.json": "a.json", "/home/me/": "me", "": "",
	} {
		if got := baseName(in); got != want {
			t.Errorf("baseName(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{
		"cannot read /tmp/x/old.json: no such file": "cannot read old.json: no such file",
		`open C:\data\old.json: denied`:             `open old.json: denied`,
		"GET /api failed (a/b)":                     "GET /api failed (a/b)",
	} {
		if got := hidePaths(in); got != want {
			t.Errorf("hidePaths(%q) = %q, want %q", in, got, want)
		}
	}
}

var actionTitle = regexp.MustCompile(`^\d+\. \*\*(.*?)\*\*`)

// TestMarkdownHeadingsAreSeparatedByOneBlankLine: every heading of the Markdown report has one blank line before
// it, never none (a list that runs into the heading) and never two; and the title of a "What to do" entry ends in
// a full stop, so that it does not run into its text.
func TestMarkdownHeadingsAreSeparatedByOneBlankLine(t *testing.T) {
	reports := map[string]*Report{"one-launch": oneLaunchReport(), "timelines": Build(Options{Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)},
		[]*reconcile.Report{reconcileWithTimelines(3)}, []string{"reconcile.json"}, nil, nil)}
	for _, name := range []string{"events", "s1ngularity", "gateway"} {
		reports[name] = goldenReport(t, name)
	}
	for name, rep := range reports {
		var md bytes.Buffer
		if err := rep.WriteMarkdown(&md); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(md.String(), "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "#") && i > 0 && lines[i-1] != "" {
				t.Errorf("%s: line %d %q has no blank line before it", name, i+1, l)
			}
			if strings.HasPrefix(l, "#") && i > 1 && lines[i-1] == "" && lines[i-2] == "" {
				t.Errorf("%s: line %d %q has two blank lines before it", name, i+1, l)
			}
			if m := actionTitle.FindStringSubmatch(l); m != nil && !strings.HasSuffix(m[1], ".") {
				t.Errorf("%s: the action %q has no full stop after its title", name, m[1])
			}
		}
	}
}

// TestPhoneTimelineText: the narrow drawing of a timeline is made for the width of a phone, so its 12 px text comes
// out at 11 px or more on a 390 px window (the acceptance) and on a 320 px one (the narrowest the report is built
// for); one wide drawing scaled to a phone would come out at 7 px.
func TestPhoneTimelineText(t *testing.T) {
	h := htmlOfReport(t, Build(Options{}, []*reconcile.Report{reconcileWithTimelines(3)}, []string{"reconcile.json"}, nil, nil))
	m := regexp.MustCompile(`<svg class="agent-tl narrow" viewBox="0 0 (\d+) (\d+)"`).FindStringSubmatch(h)
	if m == nil {
		t.Fatal("no narrow timeline")
	}
	w, _ := strconv.Atoi(m[1])
	fm := regexp.MustCompile(`\.agent-tl \.axis\{fill:var\(--muted\);font:(\d+)px`).FindStringSubmatch(css)
	if fm == nil {
		t.Fatal("the style sheet has no font size for the axis text")
	}
	font, _ := strconv.Atoi(fm[1])
	for _, window := range []int{320, 390} {
		content := window - 2*12 - (2*14 + 2) - (2*14 + 5) // page, section and card padding and borders at that width
		if px := float64(font) * float64(content) / float64(w); px < 11 {
			t.Errorf("the axis text of a timeline is %.1f px in a %d px window (%d px font, a drawing %d wide in %d px), want 11 px", px, window, font, w, content)
		}
	}
	if !strings.Contains(css, ".agent-tl.wide{display:none}.agent-tl.narrow{display:block") {
		t.Error("the phone layout does not swap the drawings")
	}
	if !strings.Contains(css, ".timeline.wide,.agent-tl.wide{display:block!important}") {
		t.Error("printing does not use the wide drawing of the timelines")
	}
}

func htmlOfReport(t *testing.T, r *Report) string {
	t.Helper()
	var b bytes.Buffer
	if err := r.WriteHTML(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}
