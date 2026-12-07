package tui

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The tabs of 'top' are called what the dashboard calls the pages they show: the Launch log and Approvals of
// the navigation, and the Activity timeline of the page of a launch. A terminal too narrow for the long names
// gets "Activity" and then "Log"; the full names come back with the room.
func TestTabLabelsMatchTheDashboard(t *testing.T) {
	index, err := os.ReadFile("../dashboard/web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	nav := map[string]bool{}
	for _, m := range regexp.MustCompile(`<span class="nav-label">([^<]+)</span>`).FindAllStringSubmatch(string(index), -1) {
		nav[m[1]] = true
	}
	for _, name := range []string{"Launch log", "Approvals"} {
		if !nav[name] {
			t.Fatalf("the dashboard navigation has no %q: %v", name, nav)
		}
	}
	timeline, err := os.ReadFile("../dashboard/web/timeline.js")
	if err != nil || !strings.Contains(string(timeline), "text: 'Activity timeline'") {
		t.Fatalf("the dashboard page of a launch is not called the Activity timeline (%v)", err)
	}

	wide := screen(loaded(t, 140, 24, Options{}))
	head := strings.SplitN(wide, "\n", 2)[0]
	for _, want := range []string{"1 Agents", "2 Launch log", "3 Activity timeline", "4 Approvals"} {
		if !strings.Contains(head, want) {
			t.Errorf("the header of a 140 column terminal has no %q:\n%s", want, head)
		}
	}
	for _, old := range []string{"2 Log", "4 Pending"} {
		if strings.Contains(head, old) {
			t.Errorf("the header still says %q:\n%s", old, head)
		}
	}
	if !strings.Contains(strings.SplitN(screen(loaded(t, 100, 24, Options{})), "\n", 2)[0], "Approvals") {
		t.Error("the header of a 100 column terminal has no Approvals tab")
	}
	// The posture stays when the names are long.
	if !strings.Contains(head, "accounted for") {
		t.Errorf("the posture is gone from the header:\n%s", head)
	}
}

// The reason column says "Not a genuine launcher", not the code; the code is in the detail pane, in brackets.
func TestReasonsAreWordsInTheList(t *testing.T) {
	m := loaded(t, 100, 30, Options{})
	all := screen(m)
	list, detail, _ := strings.Cut(all, "─ detail")
	if strings.Contains(list, "launcher-not-genuine") || strings.Contains(list, "binding-mismatch:exe") {
		t.Errorf("the list shows a reason code:\n%s", list)
	}
	if !strings.Contains(list, "Not a genuine launcher") {
		t.Errorf("the list has no title for the reason:\n%s", list)
	}
	if !strings.Contains(detail, "(launcher-not-genuine)") {
		t.Errorf("the detail pane does not carry the code:\n%s", detail)
	}
}
