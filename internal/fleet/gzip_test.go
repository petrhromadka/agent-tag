package fleet_test

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/petrhromadka/agent-tag/internal/fleet"
)

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// gzipCopy copies the directory src to a new one in which every file is
// compressed and has ".gz" added to its name.
func gzipCopy(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel+".gz")
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		return os.WriteFile(out, gzipBytes(t, data), 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

// The snapshots of a fleet directory give the same fleet when they are
// compressed: the same overview, the same hosts and the same agents.
func TestGzipSnapshotsGiveTheSameFleet(t *testing.T) {
	plain := t.TempDir()
	write(t, plain,
		at("build-1", "ht1:aaa", day(3, 9), agent("claude-code", fleet.Mine, 100), agent("cursor", fleet.Untagged, 5)),
		at("build-1", "ht1:aaa", day(1, 9), agent("claude-code", fleet.Mine, 100), agent("codex", fleet.Other, 7)),
		at("ci-7", "ht1:bbb", day(1, 9), agent("aider", fleet.Invalid, 9)),
	)
	packed := gzipCopy(t, plain)

	view := func(dir string) (string, *fleet.Model, *fleet.Index) {
		ix, m := refresh(t, dir)
		ov, err := m.Overview(t0, fleet.DefaultWindow, 7, "")
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(ov)
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(b), ".gz", ""), m, ix
	}
	wantOverview, wantModel, wantIx := view(plain)
	gotOverview, gotModel, gotIx := view(packed)
	if len(gotModel.Hosts) != 2 || len(gotModel.Problems) != 0 || gotModel.Skipped != 0 {
		t.Fatalf("the compressed directory: %d hosts, %d skipped, problems %q", len(gotModel.Hosts), gotModel.Skipped, gotModel.Problems)
	}
	if gotOverview != wantOverview {
		t.Errorf("overview differs:\n--- compressed\n%s\n--- plain\n%s", gotOverview, wantOverview)
	}
	for i, h := range wantModel.Hosts {
		g := gotModel.Hosts[i]
		if g.Name != h.Name || len(g.Obs) != len(h.Obs) {
			t.Fatalf("host %d: %s with %d observations, want %s with %d", i, g.Name, len(g.Obs), h.Name, len(h.Obs))
		}
		for j := range h.Obs {
			wa, err := wantIx.Agents(h.Obs[j])
			if err != nil {
				t.Fatal(err)
			}
			ga, err := gotIx.Agents(g.Obs[j]) // read again from the compressed file
			if err != nil {
				t.Fatal(err)
			}
			wb, _ := json.Marshal(wa)
			gb, _ := json.Marshal(ga)
			if string(wb) != string(gb) {
				t.Errorf("host %s observation %d: agents differ:\n%s\n%s", h.Name, j, gb, wb)
			}
		}
	}
}

// What a file holds decides, not its name; a bad or too large compressed file
// is named and skipped like any other.
func TestGzipFilesThatAreNotWhatTheyLookLike(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, at("a", "ht1:a", day(1, 9), agent("cursor", fleet.Untagged, 5)))
	oneFile := func(d string) []byte {
		var b []byte
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err == nil && !e.IsDir() {
				b, _ = os.ReadFile(p)
			}
			return nil
		})
		return b
	}
	snap := oneFile(dir)
	other := t.TempDir()
	write(t, other, at("b", "ht1:b", day(1, 9), agent("codex", fleet.Other, 7)))
	files := map[string][]byte{
		"b-2026-12-05T0900Z.json": gzipBytes(t, oneFile(other)), // gzip under a plain name
		"torn.json.gz":            gzipBytes(t, []byte(`{"v":1,"processes":[`)),
		"cut.json.gz":             gzipBytes(t, snap)[:20],
		"not-gzip.json.gz":        snap, // plain under a gzip name
		"bomb.json.gz":            gzipBytes(t, bytes.Repeat([]byte{' '}, fleet.MaxFileBytes+1024)),
		"readme.txt.gz":           gzipBytes(t, snap), // not a report extension
		"notes.gz":                gzipBytes(t, snap),
		".hidden.json.gz":         gzipBytes(t, snap),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	_, m := refresh(t, dir)
	problems := strings.Join(m.Problems, "\n")
	// The plain snapshot, the one under a gzip name and the gzip one under a plain name.
	if len(m.Hosts) < 2 {
		t.Errorf("hosts = %d, want the plain snapshot and the gzip one read; problems:\n%s", len(m.Hosts), problems)
	}
	for _, want := range []string{"torn.json.gz", "cut.json.gz", "bomb.json.gz"} {
		if !strings.Contains(problems, want) {
			t.Errorf("no problem names %s:\n%s", want, problems)
		}
	}
	if !strings.Contains(problems, "decompresses to more than") {
		t.Errorf("the oversized file is not said to be too large:\n%s", problems)
	}
	if strings.Contains(problems, "readme.txt") || strings.Contains(problems, "notes.gz") || strings.Contains(problems, ".hidden") {
		t.Errorf("files that are not reports were read:\n%s", problems)
	}
}
