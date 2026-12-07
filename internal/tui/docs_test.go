package tui

import (
	"os"
	"strings"
	"testing"
)

// TestDocsShowTheGoldenScreens keeps docs/top.md honest: the screens it
// shows are the golden files, character for character.
func TestDocsShowTheGoldenScreens(t *testing.T) {
	doc, err := os.ReadFile("../../docs/top.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"agents-100x30", "detail-100x30", "invalid-100x30", "agents-64x20", "log-100x24", "gateway-100x24", "gateway-use-100x24", "help-100x30", "plain-110", "enforce-agents-100x30", "enforce-detail-100x30", "enforce-log-100x24", "config-log-100x24", "activity-100x30", "activity-detail-100x30", "scope-detail-100x30", "scope-activity-100x30", "scope-activity-detail-100x30", "pending-100x24", "pending-detail-100x30", "agents-80x24", "agents-60x20", "agents-40x10", "help-60x20", "agents-24x6"} {
		g, err := os.ReadFile("testdata/" + name + ".golden")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(doc), strings.TrimRight(string(g), "\n")+"\n```") {
			t.Errorf("docs/top.md does not show the screen %s as the golden file has it; paste testdata/%s.golden into a text block", name, name)
		}
	}
}
