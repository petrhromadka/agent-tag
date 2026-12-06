package reconcile_test

import (
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/files"
)

func tensorlake(t *testing.T) *reconcile.Report {
	t.Helper()
	return scenario.RunFiles(t,
		[]scenario.Input{{Format: "events", Path: "testdata/tensorlake.ndjson", Read: telemetry.ReadEvents}},
		[]scenario.FileInput{{Format: "files", Path: "testdata/tensorlake.files.ndjson", Read: files.ReadEvents}})
}

func fileFindingKeys(rep *reconcile.Report) []string {
	var got []string
	for _, f := range rep.Files.Findings {
		got = append(got, f.Finding+" "+f.Reason+" "+strconv.Itoa(f.PID)+" "+f.Path)
	}
	sort.Strings(got)
	return got
}

// TestTensorlakeReplay: a node below `npm install` writes .claude/settings.json
// and .vscode/tasks.json and reads an SSH key; a shell the agent started reads
// the AWS credentials. The report has one finding per seeded event and none
// for the agent writing its own settings and reading its own login, an editor
// writing the same file, a public key, a README, a process of unknown ancestry
// and a shell above the install.
func TestTensorlakeReplay(t *testing.T) {
	rep := tensorlake(t)
	if rep.Files == nil {
		t.Fatal("the report has no files section")
	}
	got := fileFindingKeys(rep)
	want := append([]string(nil), scenario.TensorlakeWant...)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n got %q\nwant %q", got, want)
	}
	c := rep.Files.Counts
	if c.ConfigWritten != 2 || c.SecretAccess != 2 {
		t.Errorf("counts: %d agent-config-written, %d secret-access; want 2 and 2", c.ConfigWritten, c.SecretAccess)
	}
	if c.Events != 13 || c.Writes != 5 || c.Reads != 8 {
		t.Errorf("counts: %d events, %d reads, %d writes", c.Events, c.Reads, c.Writes)
	}
	// the agent's own settings and login, and the editor: ignored, not findings
	if c.Ignored != 3 {
		t.Errorf("ignored = %d, want 3 (the agent's settings, its login, the editor)", c.Ignored)
	}
	// the shell above npm and the process nobody recorded: no ancestry, no finding
	if c.Unjoined != 2 {
		t.Errorf("unjoined = %d, want 2", c.Unjoined)
	}
	for _, f := range rep.Files.Findings {
		if f.Frameworks == nil {
			t.Errorf("%s: no framework ids: the finding is in rules/frameworks.json", f.Finding)
		}
		if f.Finding == reconcile.FindingConfigWritten && f.Reason == reconcile.ReasonLifecycleAncestor {
			if f.Ancestor == nil || f.Ancestor.PID != 101 {
				t.Errorf("the package manager of %s: %+v, want pid 101", f.Path, f.Ancestor)
			}
			if !strings.Contains(f.Detail, "npm install") {
				t.Errorf("the detail does not name the install: %s", f.Detail)
			}
		}
		if f.Finding == reconcile.FindingFileSecretAccess && f.Reason == reconcile.ReasonAgentDescendant {
			if f.Verdict != reconcile.Untagged || f.Ancestor == nil || f.Ancestor.PID != 201 {
				t.Errorf("the agent above the reader: verdict %q, ancestor %+v", f.Verdict, f.Ancestor)
			}
		}
	}
	// the duplicate write of the same file is one finding with two events
	for _, f := range rep.Files.Findings {
		if strings.HasSuffix(f.Path, ".claude/settings.json") && f.Events != 2 {
			t.Errorf("settings.json finding has %d events, want 2", f.Events)
		}
	}
}

func TestGoldenTensorlake(t *testing.T) {
	scenario.Golden(t, tensorlake(t), "tensorlake")
}

// TestFilesSIEMEvents: every finding is a SIEM event with the framework ids.
func TestFilesSIEMEvents(t *testing.T) {
	rep := tensorlake(t)
	n := 0
	for _, e := range rep.Events(scenario.Now) {
		if strings.HasPrefix(e.Key, "files|") {
			n++
			if e.Finding == "" || e.Frameworks == nil || e.Frameworks.IsZero() {
				t.Errorf("event %s has no finding or framework ids", e.Key)
			}
		}
	}
	if n != 4 {
		t.Errorf("%d file events, want 4", n)
	}
}

func TestMergeFiles(t *testing.T) {
	a, b := tensorlake(t).Files, tensorlake(t).Files
	m := reconcile.MergeFiles(a, nil, b)
	if len(m.Findings) != len(a.Findings) {
		t.Errorf("merged %d findings, want the %d of one report", len(m.Findings), len(a.Findings))
	}
	if m.Counts.Events != 26 || m.Counts.SecretAccess != 2 || m.Counts.ConfigWritten != 2 {
		t.Errorf("merged counts %+v", m.Counts)
	}
	for _, f := range m.Findings {
		if f.Events != 2*func() int {
			for _, x := range a.Findings {
				if x.Path == f.Path && x.PID == f.PID {
					return x.Events
				}
			}
			return 0
		}() {
			t.Errorf("%s: %d events after the merge", f.Path, f.Events)
		}
	}
	if reconcile.MergeFiles(nil, nil) != nil {
		t.Error("merging nothing is not nil")
	}
}
