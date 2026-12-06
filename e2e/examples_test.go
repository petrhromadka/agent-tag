package e2e

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestExamples runs the scenarios of examples/ the way a reader does, with
// sh, and checks that each one prints what its README promises: a tagged
// session, verify and scan, reconcile against sample telemetry, and the
// gateway with a fake model API. The scripts build the two helper programs
// with the Go toolchain themselves and run against the agent-tag binary of
// this test. They are POSIX sh and not run on Windows (examples/README.md).
func TestExamples(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the examples are POSIX sh scripts for Linux and macOS")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin := buildBinary(t)

	cases := []struct {
		script string
		want   []string
	}{
		{"01-tag-a-session.sh", []string{
			"agt2_", "release-bot", " running", "run --tag agt2_",
			"launch log, the start line", `"event":"start"`,
			"idle for 1s", `"SessionStart"`,
			"refusing to run: tag revoked", "(exit 125, as expected)", "Done. Next:",
		}},
		{"02-verify-and-scan.sh", []string{
			"valid", "is allowed", "tag binding not satisfied", "(exit 1, as expected)",
			"run by pid", "Platform team, release-bot", "Done.",
		}},
		{"03-reconcile.sh", []string{
			"4 agents: 1 verified (1 mine), 0 other owner, 2 claim invalid, 1 untagged",
			"verified (mine)", "launcher-not-genuine", "revoked", "untagged",
			"is not a known agent-tag build", "Done. Next:",
		}},
		{"04-gateway.sh", []string{
			"HTTP 200, the model says", "refused with HTTP 401", "(exit 1, as expected)",
			"agent-tag fields seen: none", "forwarded 200 verified /anthropic/v1/messages",
			"forwarded 200 verified /openai/v1/chat/completions", "rejected 401 untagged /anthropic/v1/messages",
			"(launch log)", "Done.",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.script, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			tmp := t.TempDir()
			c := exec.CommandContext(ctx, sh, filepath.Join("..", "examples", tc.script))
			c.Env = append(os.Environ(), "AGENT_TAG_BIN="+bin, "TMPDIR="+tmp)
			out, err := c.CombinedOutput()
			if err != nil {
				t.Fatalf("%s: %v\n%s", tc.script, err, out)
			}
			for _, want := range tc.want {
				if !strings.Contains(string(out), want) {
					t.Errorf("%s output lacks %q:\n%s", tc.script, want, out)
				}
			}
			// The example removes its scratch directory and every process it started.
			if left, _ := filepath.Glob(filepath.Join(tmp, "agent-tag-example.*")); len(left) != 0 {
				t.Errorf("%s left %v behind", tc.script, left)
			}
		})
	}
}
