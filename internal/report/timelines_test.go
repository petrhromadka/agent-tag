package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

func launchHex(i int) string { return fmt.Sprintf("%032x", i+1) }

// reconcileWithTimelines is a report of n agents that each have a launch id, tool calls and, for the two newest,
// gateway requests; the newest agent's name is HTML.
func reconcileWithTimelines(n int) *reconcile.Report {
	rep := &reconcile.Report{V: reconcile.SchemaVersion, Counts: reconcile.Counts{Agents: n, Untagged: n}, Actions: &reconcile.Actions{}, LLM: &reconcile.LLM{}}
	for i := range n {
		start := time.Date(2026, 12, 6, 10, i, 0, 0, time.UTC)
		name := fmt.Sprintf("agent-%d", i)
		if i == n-1 {
			name = `<img src=x onerror=alert(1)>`
		}
		rep.Processes = append(rep.Processes, reconcile.Row{Device: "host-1", PID: 100 + i, Start: start.Format(time.RFC3339), Role: reconcile.RoleAgent,
			Verdict: reconcile.Untagged, Agent: name, LaunchID: launchHex(i), Sources: []string{"launchlog"}})
		rep.Actions.Launches = append(rep.Actions.Launches, reconcile.ActionLaunch{LaunchID: launchHex(i), Device: "host-1", Calls: 40, Failed: 2, Denied: 1,
			First: start.Add(5 * time.Second).Format(time.RFC3339), Last: start.Add(8 * time.Minute).Format(time.RFC3339)})
		if i >= n-2 {
			rep.LLM.Launches = append(rep.LLM.Launches, reconcile.LLMLaunch{LaunchID: launchHex(i), Device: "host-1", Requests: 12, Forwarded: 9, Rejected: 3,
				First: start.Add(10 * time.Second).Format(time.RFC3339), Last: start.Add(6 * time.Minute).Format(time.RFC3339), Verdicts: map[string]int{}})
		}
	}
	return rep
}

func TestReportDrawsTheTimelinesOfTheTopAgentsAsStaticSVG(t *testing.T) {
	rep := Build(Options{Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}, []*reconcile.Report{reconcileWithTimelines(9)}, []string{"reconcile.json"}, nil, nil)
	if len(rep.Timelines) != maxTimelines {
		t.Fatalf("%d timelines for 9 agents, want the top %d", len(rep.Timelines), maxTimelines)
	}
	var html, md, js bytes.Buffer
	if err := rep.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	h := html.String()
	if n := strings.Count(h, `<svg class="agent-tl"`); n != maxTimelines {
		t.Errorf("%d timeline SVGs, want %d", n, maxTimelines)
	}
	for _, want := range []string{`id="timelines"`, `href="#timelines"`, "40 calls, 1 refused, 2 failed", "12 requests, 3 refused", "Tool calls", "Gateway",
		"not recorded: reconcile --gateway-log gateway.jsonl", "40 tool calls, 2 failed, 1 refused from 10:08:05 to 10:16:00 UTC."} {
		if !strings.Contains(h, want) {
			t.Errorf("the HTML report lacks %q", want)
		}
	}
	// The SVG is static: no script, no event handler, no external reference, and every drawing carries its text.
	for _, bad := range []string{"<script", "onclick", "onload", "href=\"http", "xlink:href", "<foreignObject"} {
		if strings.Contains(h, bad) {
			t.Errorf("the report contains %q", bad)
		}
	}
	// The name is HTML-escaped in the page and backslash-escaped in Markdown, so it is text in both.
	if strings.Contains(h, "<img src=x") || !strings.Contains(h, "&lt;img src=x") || strings.Contains(strings.ReplaceAll(md.String(), `\<img`, ""), "<img src=x") {
		t.Error("an agent name that is HTML reached the report unescaped")
	}
	if !strings.Contains(md.String(), "## Agent timelines") || !strings.Contains(md.String(), "40 tool calls, 2 failed, 1 refused") {
		t.Errorf("Markdown lacks the timelines:\n%s", md.String())
	}
	var doc struct {
		Timelines []struct {
			LaunchID  string `json:"launch_id"`
			ToolCalls *struct {
				Count   int `json:"count"`
				Refused int `json:"refused"`
			} `json:"tool_calls"`
			Gateway *struct{ Count int } `json:"gateway"`
		} `json:"timelines"`
	}
	if err := json.Unmarshal(js.Bytes(), &doc); err != nil || len(doc.Timelines) != maxTimelines {
		t.Fatalf("JSON: %v, %d timelines", err, len(doc.Timelines))
	}
	if doc.Timelines[0].ToolCalls == nil || doc.Timelines[0].ToolCalls.Count != 40 || doc.Timelines[0].Gateway == nil || doc.Timelines[maxTimelines-1].Gateway != nil {
		t.Errorf("JSON timelines: %+v", doc.Timelines)
	}
}

func TestReportWithoutToolCallsOrGatewayHasNoTimelines(t *testing.T) {
	plain := reconcileWithTimelines(3)
	plain.Actions, plain.LLM = nil, nil
	rep := Build(Options{Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}, []*reconcile.Report{plain}, []string{"reconcile.json"}, nil, nil)
	var html, md, js bytes.Buffer
	_ = rep.WriteHTML(&html)
	_ = rep.WriteMarkdown(&md)
	_ = rep.WriteJSON(&js)
	if len(rep.Timelines) != 0 || strings.Contains(html.String(), "timelines") || strings.Contains(md.String(), "Agent timelines") || strings.Contains(js.String(), "timelines") {
		t.Error("a report without tool calls or gateway data has timelines")
	}
}
