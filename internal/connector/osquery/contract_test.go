package osquery_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/connector/connectortest"
	"github.com/petrhromadka/agent-tag/internal/connector/osquery"
	"github.com/petrhromadka/agent-tag/internal/reconcile"
	"github.com/petrhromadka/agent-tag/internal/reconcile/scenario"
)

// logDir writes the scenario's osqueryd results log (event format, as
// documented in osquery's docs/wiki/deployment/logging.md) the way a rotating
// filesystem logger leaves it: the older half in a rotated, compressed file,
// the newer half in the live file, which ends in a line osqueryd is still
// writing.
func logDir(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile("../../telemetry/osquery/testdata/resultlog.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(strings.TrimRight(string(data), "\n")+"\n", "\n")
	half := len(lines) / 2
	dir := filepath.Join(t.TempDir(), "logs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write([]byte(strings.Join(lines[:half], ""))); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "osqueryd.results.log.1.gz"), gz.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	live := strings.Join(lines[half:], "") + `{"name":"pack_agent-tag_process_exec","hostIdentifier":"build-1.exa`
	if err := os.WriteFile(filepath.Join(dir, "osqueryd.results.log"), []byte(live), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func source(t *testing.T, dir string) connector.Source {
	t.Helper()
	env, _ := connectortest.Env(t, "osquery")
	env.Dir = filepath.Dir(dir)
	raw, _ := json.Marshal(map[string]any{"type": "osquery", "paths": []string{"logs/osqueryd.results.log*"}})
	s, err := osquery.NewSource(raw, env)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestPullWindow reads the rotated and the live file, keeps the lines
// logged in the window, leaves the unfinished last line for the next pull,
// and yields the scenario's verdicts.
func TestPullWindow(t *testing.T) {
	s := source(t, logDir(t))
	day := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var buf connector.Buffer
	if err := connector.PullInto(context.Background(), s, connector.Window{From: day, To: day.Add(24 * time.Hour)}, &buf); err != nil {
		t.Fatal(err)
	}
	r := reconcile.New(scenario.Config())
	emit := r.AddInput("osquery", "connector osquery", "")
	for _, e := range buf.Events {
		if err := emit(e); err != nil {
			t.Fatal(err)
		}
	}
	rep := r.Finish()
	scenario.Check(t, rep)
	if len(rep.Problems) != 0 {
		t.Fatalf("problems: %v", rep.Problems)
	}

	// A window before the first line holds nothing.
	var none connector.Buffer
	if err := connector.PullInto(context.Background(), s, connector.Window{From: day.Add(-24 * time.Hour), To: day}, &none); err != nil {
		t.Fatal(err)
	}
	if len(none.Events) != 0 {
		t.Fatalf("%d events from a window before the log", len(none.Events))
	}
}

// TestPullNoFile fails when no file matches: a wrong path must not look like
// a quiet fleet.
func TestPullNoFile(t *testing.T) {
	s := source(t, filepath.Join(t.TempDir(), "logs"))
	var buf connector.Buffer
	err := s.Pull(context.Background(), connector.Window{From: connectortest.Now.Add(-time.Hour), To: connectortest.Now}, &buf)
	if err == nil || !strings.Contains(err.Error(), "no file matches") {
		t.Fatalf("err %v, want no file matches", err)
	}
}
