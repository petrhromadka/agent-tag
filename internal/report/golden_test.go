package report

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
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
