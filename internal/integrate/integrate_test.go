package integrate

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files of the integrate tests")

type goldenCase struct {
	Options
	name string
}

// goldenCases lists the configurations the snapshots cover: every agent,
// managed and not, on Linux and Windows; macOS for Claude Code and Codex;
// fail-closed for Claude Code and Codex.
func goldenCases() []goldenCase {
	var cases []goldenCase
	add := func(agent, osName string, managed, failClosed bool) {
		o := Options{
			Agent: agent, TagID: "agt2_56475aa75463474c0285df5dbf2bcab7_0123456789abcdef",
			KID: "56475aa75463474c0285df5dbf2bcab7", AgentName: "claude", Bin: "/usr/local/bin/agent-tag",
			OS: osName, Managed: managed, FailClosed: failClosed,
		}
		if osName == "windows" {
			o.Bin = `C:\Program Files\agent-tag\agent-tag.exe`
		}
		kind := "user"
		if managed {
			kind = "managed"
		}
		name := agent + "_" + kind + "_" + osName
		if failClosed {
			name += "_failclosed"
		}
		cases = append(cases, goldenCase{o, name})
	}
	for _, agent := range Agents() {
		for _, managed := range []bool{true, false} {
			for _, osName := range []string{"linux", "windows"} {
				add(agent, osName, managed, false)
			}
			if agent == ClaudeCode || agent == Codex {
				add(agent, "darwin", managed, false)
				add(agent, "linux", managed, true)
				add(agent, "windows", managed, true)
			}
		}
	}
	return cases
}

func TestGolden(t *testing.T) {
	for _, c := range goldenCases() {
		t.Run(c.name, func(t *testing.T) {
			plan, err := Generate(c.Options)
			if err != nil {
				t.Fatal(err)
			}
			again, _ := Generate(c.Options)
			if plan.Text() != again.Text() {
				t.Fatal("output is not deterministic")
			}
			golden(t, filepath.Join("testdata", c.name, "plan.txt"), []byte(plan.Text()))
			for _, f := range plan.Files {
				golden(t, filepath.Join("testdata", c.name, f.Name), f.Content)
				if strings.HasSuffix(f.Name, ".json") && !json.Valid(f.Content) {
					t.Errorf("%s is not valid JSON:\n%s", f.Name, f.Content)
				}
				if !bytes.HasSuffix(f.Content, []byte("\n")) {
					t.Errorf("%s lacks a trailing newline", f.Name)
				}
			}
		})
	}
}

func golden(t *testing.T, path string, got []byte) {
	t.Helper()
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update to create it)", err)
	}
	if !bytes.Equal(want, got) {
		t.Errorf("%s differs from the generated output (run with -update to accept):\n--- want\n%s\n--- got\n%s", path, want, got)
	}
}
