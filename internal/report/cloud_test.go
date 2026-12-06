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

// The cloud agents of a reconcile report reach the report: the section in the
// HTML, Markdown and JSON, the entries of the list of what to do and the
// status of the header. The counts are those the reconciler seeded.
func TestCloudAgentsInReport(t *testing.T) {
	const file = "../reconcile/testdata/cloud.golden.json"
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := report.ReadReconcile(file, data)
	if err != nil {
		t.Fatal(err)
	}
	r := report.Build(report.Options{Generated: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)}, []*reconcile.Report{rep}, []string{file}, nil, nil)
	if r.Cloud == nil || r.Cloud.Counts.Sessions != 6 || r.Cloud.Counts.Verified != 2 || r.Cloud.Counts.ClaimInvalid != 2 || r.Cloud.Counts.Untagged != 1 || r.Cloud.Counts.OtherOwner != 1 {
		t.Fatalf("cloud section: %+v", r.Cloud)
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
		for _, want := range []string{"Cloud agents", "binding-mismatch:repo", "cloud-agent-untagged", "cloud-agent-workflow-write", "acme/web"} {
			if !strings.Contains(doc, want) {
				t.Errorf("%s: no %q", name, want)
			}
		}
	}
	if !strings.Contains(html.String(), `href="#cloud"`) || !strings.Contains(html.String(), "need attention") {
		t.Error("html: the navigation and the header do not mention the cloud agents")
	}
	if !strings.Contains(js.String(), `"cloud":`) || !strings.Contains(js.String(), `"claim-invalid"`) {
		t.Error("json: no cloud member")
	}
	var titles []string
	for _, a := range r.Actions {
		titles = append(titles, a.Title)
	}
	all := strings.Join(titles, "\n")
	for _, want := range []string{"outside the repositories their tag allows", "asked by people their tag does not allow", "no tag names", "write workflow files", "another owner"} {
		if !strings.Contains(all, want) {
			t.Errorf("no action about %q in:\n%s", want, all)
		}
	}
	if len(r.Frameworks) == 0 {
		t.Error("the cloud verdicts carry no framework ids")
	}
}
