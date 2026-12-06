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
// session, verify and scan, reconcile against sample telemetry, the
// gateway with a fake model API, a revocation that ends a running agent,
// a human approval of a held tool call and drift of an agent's
// configuration. A script exits non-zero when the behaviour it shows does not
// happen, and has to finish within exampleBudget. The scripts build the two helper programs
// with the Go toolchain themselves and run against the agent-tag binary of
// this test. They are POSIX sh and not run on Windows (examples/README.md).
func TestExamples(t *testing.T) {
	// The budget of examples/README.md: "each runs in under 90 seconds". The scripts take a few
	// seconds; the rest is the build of the helpers and a loaded runner.
	const exampleBudget = 90 * time.Second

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
		{"05-revoke-a-running-agent.sh", []string{
			"are still running", "revoked agt2_", "revoked: r", "the tag was revoked at",
			"reason=revoked action=report outcome=reported",
			"reason=revoked action=stop outcome=terminated",
			": gone", "is not the revocation's to stop: still running", "Done.",
		}},
		{"06-human-approval.sh", []string{
			"hook> allowed (exit 0)", "hook> refused (exit 2)", "this tool call needs a human approval",
			"approved apr_", "(10m0s, one use)", "the approval was for one use and is used up",
			"intact", "tail:        none: the last record is attested", `"approval":"granted"`, `"approved_by":`,
			"signer pinned: the signer is the key you named", "does not match the manifest",
			"(exit 1, as expected)", "Done.",
		}},
		{"07-config-drift.sh", []string{
			"nothing is new, changed or removed", "agent BOM valid", "2 new, 2 changed, 0 removed",
			"the executable's content", "the file's content", "project-hook",
			"fail  drift      MCP server docs-helper", "agent BOM not valid",
			"config-unapproved-at-launch", "(exit 1, as expected)", "Done.",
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
			began := time.Now()
			out, err := c.CombinedOutput()
			if took := time.Since(began); err == nil && took > exampleBudget {
				t.Errorf("%s took %s, want less than %s", tc.script, took.Round(time.Second), exampleBudget)
			}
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
