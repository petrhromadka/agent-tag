package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
)

// reconcileWithActions is a reconcile report with one verified agent and the
// action section the reconciler builds from an action log: two launches, a
// finding for a launch nobody knows, and records without a launch id.
func reconcileWithActions() *reconcile.Report {
	return &reconcile.Report{
		V:      reconcile.SchemaVersion,
		Counts: reconcile.Counts{Agents: 1, Verified: 1, Mine: 1},
		Processes: []reconcile.Row{{
			Device: "host-1", PID: 100, Start: "2026-12-06T10:00:00Z", Role: reconcile.RoleAgent, Verdict: reconcile.Verified,
			Owner: "Platform team", Agent: "release-bot", Mine: true, Sources: []string{"launchlog"},
		}},
		Actions: &reconcile.Actions{
			Launches: []reconcile.ActionLaunch{
				{LaunchID: strings.Repeat("a1", 16), Device: "host-1", Verdict: reconcile.Verified, Owner: "Platform team", Agent: "release-bot", TagID: "agt2_aa_bb",
					Calls: 3, Pre: 3, Post: 3, Failed: 1, Tools: []reconcile.ToolCount{{Tool: "Bash", Count: 2}, {Tool: "mcp__memory__create_entities", Count: 1}},
					Classes: map[string]int{"shell": 2, "mcp": 1}, MCPServers: []string{"memory"}, First: "2026-12-06T10:00:01Z", Last: "2026-12-06T10:05:00Z"},
				{LaunchID: strings.Repeat("b2", 16), Device: "host-2", Verdict: reconcile.ClaimInvalid, Reason: reconcile.ReasonBinding + "host", Owner: "Someone <b>else</b>",
					Calls: 7, Pre: 7, Post: 6, Tools: []reconcile.ToolCount{{Tool: "Write", Count: 7}}, First: "2026-12-06T11:00:00Z", Last: "2026-12-06T11:10:00Z"},
			},
			Unattributed: 4,
			Findings: []reconcile.ActionFinding{
				{Finding: reconcile.FindingActionUnknownLaunch, LaunchID: strings.Repeat("c3", 16), Calls: 2, Detail: "the action log has 2 tool calls under launch c3, and no launch log record knows that launch"},
			},
		},
	}
}

func TestToolCallsSection(t *testing.T) {
	rep := Build(Options{Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}, []*reconcile.Report{reconcileWithActions()}, []string{"reconcile.json"}, nil, nil)
	tc := rep.ToolCalls
	if tc == nil || tc.Calls != 10 || tc.Failed != 1 || tc.Unattributed != 4 || len(tc.Launches) != 2 || tc.Launches[0].Calls != 7 {
		t.Fatalf("tool calls: %+v", tc)
	}
	if len(tc.Tools) != 3 || tc.Tools[0].Tool != "Write" || tc.Tools[0].Count != 7 || tc.Classes["shell"] != 2 || len(tc.MCPServers) != 1 {
		t.Errorf("tools, classes and servers: %+v", tc)
	}
	// What to do: the unknown launch and the calls of an agent whose claim does not hold.
	var titles []string
	for _, a := range rep.Actions {
		titles = append(titles, a.Title)
	}
	joined := strings.Join(titles, "\n")
	if !strings.Contains(joined, "Tool calls recorded under launch c3c3c3c3c3c3") || !strings.Contains(joined, "7 tool calls by 1 agent whose tag claim does not hold") {
		t.Errorf("the what-to-do list lacks the tool call entries:\n%s", joined)
	}

	var md, html, js bytes.Buffer
	if err := rep.WriteMarkdown(&md); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteHTML(&html); err != nil {
		t.Fatal(err)
	}
	if err := rep.WriteJSON(&js); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"## Tool calls", "10 tool calls by 2 launches", "Write 7", "Bash 2", "memory", "unknown-launch"} {
		if !strings.Contains(md.String(), want) {
			t.Errorf("Markdown lacks %q:\n%s", want, md.String())
		}
	}
	for _, want := range []string{`id="tool-calls"`, `href="#tool-calls"`, "<strong>7</strong> Write", "MCP servers called: memory", "unknown-launch"} {
		if !strings.Contains(html.String(), want) {
			t.Errorf("HTML lacks %q", want)
		}
	}
	// Telemetry text is escaped: an owner name that is HTML never reaches the page as HTML.
	if strings.Contains(html.String(), "<b>else</b>") || strings.Contains(md.String(), "<b>else</b>") {
		t.Error("an owner name was written unescaped")
	}
	var doc struct {
		ToolCalls struct {
			Calls    int `json:"calls"`
			Launches []struct {
				LaunchID string `json:"launch_id"`
				Calls    int    `json:"calls"`
			} `json:"launches"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(js.Bytes(), &doc); err != nil || doc.ToolCalls.Calls != 10 || len(doc.ToolCalls.Launches) != 2 {
		t.Errorf("JSON: %v %+v", err, doc)
	}

	// Without action logs the report has no such section anywhere.
	plain := reconcileWithActions()
	plain.Actions = nil
	rep = Build(Options{Generated: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}, []*reconcile.Report{plain}, []string{"reconcile.json"}, nil, nil)
	md.Reset()
	html.Reset()
	js.Reset()
	_ = rep.WriteMarkdown(&md)
	_ = rep.WriteHTML(&html)
	_ = rep.WriteJSON(&js)
	if rep.ToolCalls != nil || strings.Contains(md.String(), "Tool calls") || strings.Contains(html.String(), "tool-calls") || strings.Contains(js.String(), "tool_calls") {
		t.Error("a report without action logs has a tool calls section")
	}
}
