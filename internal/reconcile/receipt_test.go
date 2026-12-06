package reconcile_test

import (
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/tag"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
	"github.com/petrhromadka/agent-tag/internal/telemetry/launches"
)

// TestReceiptChainColumn reconciles the launch of a sub-agent under a chain
// of two delegation receipts (spec section 17.7): the chain shows in the
// row, a receipt revoked before the launch makes the claim invalid, and one
// revoked after it only lapses the launch. The launch is genuine otherwise:
// a launcher that runs `agent-tag run --receipt` (no --tag on the command
// line), the genuine launcher binary and the agent binary T1 is bound to.
func TestReceiptChainColumn(t *testing.T) {
	fp := tag.Fingerprint(scenario.Mine.Public().(ed25519.PublicKey))
	r1 := "agr_" + fp + "_1111111111111111"
	r2 := "agr_" + fp + "_2222222222222222"
	const chain = "648bd815680e297359cc9edb39eb7a7f82b6c5ae11ae636951c2dde980352242"
	launched := time.Date(2026, 12, 1, 10, 20, 0, 0, time.UTC)

	events := `{"source":"events","time":"2026-12-01T10:20:00Z","device":"build-1.example.com","pid":61001,"start":"2026-12-01T10:20:00Z","ppid":1,"image":"/usr/local/bin/agent-tag","sha256":"` + scenario.LauncherSHA256 + `","command_line":"agent-tag run --receipt ` + r2 + ` -- claude","account":{"id":"1001","name":"builder"}}
{"source":"events","time":"2026-12-01T10:20:00.250Z","device":"build-1.example.com","pid":61002,"start":"2026-12-01T10:20:00.250Z","ppid":61001,"parent_start":"2026-12-01T10:20:00Z","image":"/opt/claude/bin/claude","sha256":"` + scenario.ClaudeSHA256 + `","command_line":"claude","account":{"id":"1001","name":"builder"}}
`
	launchLog := `{"v":1,"event":"start","time":"2026-12-01T10:20:00.26Z","launch_id":"6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b","tag_id":"` + scenario.T1 + `","kid":"` + fp + `","owner":"Platform team","agent":"release-bot","kind":"claude-code","host":"build-1","user":{"id":"1001","name":"builder"},"launcher_pid":61001,"launcher_start":"2026-12-01T10:20:00Z","child_pid":61002,"child_start":"2026-12-01T10:20:00.25Z","command":"claude","exe_path":"/opt/claude/bin/claude","exe_sha256":"` + scenario.ClaudeSHA256 + `","receipt":"` + r2 + `","chain":"` + chain + `","chain_depth":2,"sub_agent":"reviewer","receipts":["` + r1 + `","` + r2 + `"]}
`
	run := func(t *testing.T, revoked ...tag.Revocation) *reconcile.Row {
		t.Helper()
		cfg := scenario.Config()
		if len(revoked) > 0 {
			trust := cfg.Trust
			tok, err := tag.SignRevocationList(scenario.Mine, tag.RevocationList{
				Seq: 3, IssuedAt: scenario.Now.Unix(), Updated: scenario.Now.Unix(), Receipts: revoked,
			})
			if err != nil {
				t.Fatal(err)
			}
			rl, err := tag.ParseRevocationList(tok, trust)
			if err != nil {
				t.Fatal(err)
			}
			cfg.Revocations = tag.Revocations{rl}
		}
		rec := reconcile.New(cfg)
		for _, in := range []struct {
			name, format, data string
			read               telemetry.Reader
		}{{"events.ndjson", "events", events, telemetry.ReadEvents}, {"launches.jsonl", "launchlog", launchLog, launches.Read}} {
			if err := in.read(strings.NewReader(in.data), rec.AddInput(in.format, in.name, "")); err != nil {
				t.Fatalf("%s: %v", in.name, err)
			}
		}
		rep := rec.Finish()
		row := scenario.Verdict(rep, "build-1.example.com", 61002)
		if row == nil {
			t.Fatalf("no row for the agent")
		}
		return row
	}

	t.Run("the chain shows in the row of a verified launch", func(t *testing.T) {
		row := run(t)
		if row.Verdict != reconcile.Verified || row.TagID != scenario.T1 {
			t.Fatalf("verdict %s %s (%s), tag %s", row.Verdict, row.Reason, row.Detail, row.TagID)
		}
		if row.Receipt != r2 || row.Chain != chain || row.ChainDepth != 2 || row.SubAgent != "reviewer" {
			t.Errorf("chain columns: %+v", row)
		}
	})
	t.Run("a receipt revoked before the launch refuses the claim", func(t *testing.T) {
		row := run(t, tag.Revocation{ID: r1, At: launched.Add(-time.Hour).Unix(), Reason: "task cancelled"})
		if row.Verdict != reconcile.ClaimInvalid || row.Reason != reconcile.ReasonRevoked || !strings.Contains(row.Detail, r1) {
			t.Errorf("verdict %s %s (%s)", row.Verdict, row.Reason, row.Detail)
		}
	})
	t.Run("a receipt revoked after the launch is a lapse", func(t *testing.T) {
		row := run(t, tag.Revocation{ID: r2, At: launched.Add(time.Hour).Unix()})
		if row.Verdict != reconcile.Verified || row.Lapse != reconcile.ReasonRevoked || row.LapseAt == "" {
			t.Errorf("verdict %s, lapse %q at %q", row.Verdict, row.Lapse, row.LapseAt)
		}
	})
}
