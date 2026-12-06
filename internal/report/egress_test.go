package report_test

import (
	"bytes"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/report"
)

// The AI egress of a reconcile report reaches the report: the section per
// host in the HTML, Markdown and JSON, the entries of the list of what to do
// and the status of the header.
func TestEgressInReport(t *testing.T) {
	const file = "../reconcile/testdata/egress.golden.json"
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := report.ReadReconcile(file, data)
	if err != nil {
		t.Fatal(err)
	}
	r := report.Build(report.Options{Generated: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}, []*reconcile.Report{rep}, []string{file}, nil, nil)
	if r.Egress == nil || r.Egress.Counts.Unattributed != 1 || r.Egress.Counts.OutsideScope != 1 || len(r.Egress.Findings) != 2 {
		t.Fatalf("egress section: %+v", r.Egress)
	}
	var html, md, js bytes.Buffer
	if err := r.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := r.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	for name, doc := range map[string]string{"html": html.String(), "markdown": md.String()} {
		for _, want := range []string{"Unattributed AI egress", "egress-unattributed", "egress-outside-scope", "api.openai.com", "shared"} {
			if !strings.Contains(doc, want) {
				t.Errorf("%s: no %q", name, want)
			}
		}
	}
	if !strings.Contains(html.String(), `href="#egress"`) || !strings.Contains(html.String(), "need attention") {
		t.Error("html: the navigation and the header do not mention the egress")
	}
	if !strings.Contains(js.String(), `"egress":`) {
		t.Error("json: no egress member")
	}
	var titles []string
	for _, a := range r.Actions {
		titles = append(titles, a.Title)
	}
	all := strings.Join(titles, "\n")
	for _, want := range []string{"reached AI hosts its tag does not allow", "talked to AI endpoints and no valid tag stands behind them"} {
		if !strings.Contains(all, want) {
			t.Errorf("no action %q in:\n%s", want, all)
		}
	}
}
