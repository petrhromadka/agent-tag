package reconcile_test

import (
	"bytes"
	"fmt"
	"io"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
	"github.com/petrhromadka/agent-tag/internal/telemetry"
)

// benchEvents is the size of the benchmark: the roadmap requires one
// million events reconciled in under a minute on a CI runner.
const benchEvents = 1_000_000

// BenchmarkReconcile1M reads one million events in the normalized format
// (parsing included), builds the process trees, verifies every launch and
// writes the lookup table. CI runs it once (-benchtime 1x) and it fails when
// one run takes a minute or more. The events spread over 500 devices: 40%
// of the process trees are launches (a shell, the launcher, the agent and
// three descendants), 10% untagged agents, the rest unrelated processes.
func BenchmarkReconcile1M(b *testing.B) {
	data, n := benchInput(benchEvents)
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		r := reconcile.New(scenario.Config())
		if err := telemetry.ReadEvents(bytes.NewReader(data), r.AddInput("events", "bench.ndjson", "")); err != nil {
			b.Fatal(err)
		}
		rep := r.Finish()
		if err := rep.WriteCSV(io.Discard); err != nil {
			b.Fatal(err)
		}
		elapsed := time.Since(start)
		if rep.Counts.Events != n {
			b.Fatalf("reconciled %d events, want %d", rep.Counts.Events, n)
		}
		b.ReportMetric(float64(rep.Counts.Agents), "agents")
		if elapsed >= time.Minute {
			b.Fatalf("%d events took %s, the budget is 1m", n, elapsed)
		}
		b.Logf("%d events, %d processes, %d agents (%d verified, %d claim invalid, %d untagged) in %s",
			n, rep.Counts.Processes, rep.Counts.Agents, rep.Counts.Verified+rep.Counts.OtherOwner, rep.Counts.ClaimInvalid, rep.Counts.Untagged, elapsed)
	}
}

// benchInput generates the benchmark's events.
func benchInput(want int) ([]byte, int) {
	var buf bytes.Buffer
	buf.Grow(want * 330)
	base := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const devices = 500
	pids := make([]int, devices)
	n := 0
	ev := func(dev, pid int, start time.Time, ppid int, pstart time.Time, image, sha, cmd, uid string) {
		ts := telemetry.FormatTime(start)
		fmt.Fprintf(&buf, `{"source":"bench","time":%q,"device":"host-%d.example.com","pid":%d,"start":%q,"ppid":%d,"parent_start":%q,"image":%q,"sha256":%q,"command_line":%q,"account":{"id":%q,"name":"user%s"}}`+"\n",
			ts, dev, pid, ts, ppid, telemetry.FormatTime(pstart), image, sha, cmd, uid, uid)
		n++
	}
	for unit := 0; n < want; unit++ {
		dev := unit % devices
		t := base.Add(time.Duration(unit) * 37 * time.Millisecond)
		next := func() int { pids[dev] += 1 + unit%3; return 1000 + pids[dev]%4000000 }
		shell, shellStart := next(), t
		ev(dev, shell, shellStart, 1, base, "/usr/bin/bash", scenario.ShellSHA256, "-bash", "1001")
		switch {
		case unit%10 < 4:
			l, ls := next(), t.Add(time.Second)
			launcher := scenario.LauncherSHA256
			if unit%40 == 3 {
				launcher = scenario.FakeLauncherSHA256
			}
			ev(dev, l, ls, shell, shellStart, "/usr/local/bin/agent-tag", launcher, "agent-tag run --tag "+scenario.T3+" -- codex", "1001")
			a, as := next(), ls.Add(250*time.Millisecond)
			ev(dev, a, as, l, ls, "/usr/local/bin/codex", scenario.CodexSHA256, "codex", "1001")
			for d := 0; d < 3 && n < want; d++ {
				ev(dev, next(), as.Add(time.Duration(d+1)*time.Second), a, as, "/usr/bin/node", scenario.NodeSHA256, "node /opt/mcp/server.js", "1001")
			}
		case unit%10 == 4:
			a, as := next(), t.Add(time.Second)
			ev(dev, a, as, shell, shellStart, "/usr/bin/node", scenario.NodeSHA256, "node /usr/lib/node_modules/@anthropic-ai/claude-code/cli.js", "1001")
			for d := 0; d < 2 && n < want; d++ {
				ev(dev, next(), as.Add(time.Duration(d+1)*time.Second), a, as, "/usr/bin/git", scenario.ShellSHA256, "git status", "1001")
			}
		default:
			for d := 0; d < 5 && n < want; d++ {
				ev(dev, next(), t.Add(time.Duration(d+1)*time.Second), shell, shellStart, "/usr/bin/make", scenario.ShellSHA256, "make -j8", "1001")
			}
		}
	}
	return buf.Bytes(), n
}

var _ = reconcile.Verified
