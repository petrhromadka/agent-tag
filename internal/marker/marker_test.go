package marker

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWriteScanRemove(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "agent-tag", "active")
	m := Marker{TagID: "agt_aaaaaaaaaaaa_bbbbbbbbbbbb", KID: "aaaaaaaaaaaa", Owner: "o", Agent: "a", LauncherPID: os.Getpid(), Started: "2026-01-01T00:00:00Z"}
	path, err := Write(dir, m)
	if err != nil {
		t.Fatal(err)
	}
	if want := FileName(m.TagID, m.LauncherPID); filepath.Base(path) != want {
		t.Fatalf("marker named %s, want %s", filepath.Base(path), want)
	}
	// A dead launcher and an unrelated file in the same directory.
	stale := Marker{TagID: "agt_aaaaaaaaaaaa_cccccccccccc", KID: "aaaaaaaaaaaa", LauncherPID: 0x7ffffff0, Started: "2026-01-02T00:00:00Z"}
	if _, err := Write(dir, stale); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.json"), []byte(`{"x":1}`), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("scanned %d markers, want 2", len(got))
	}
	if !got[0].Alive || got[0].TagID != m.TagID {
		t.Errorf("first marker: %+v", got[0])
	}
	if got[1].Alive {
		t.Errorf("marker of a dead pid reported alive")
	}

	if err := Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := Remove(path); err != nil {
		t.Fatalf("removing twice: %v", err)
	}
	if got, _ := Scan(dir); len(got) != 1 {
		t.Fatalf("after remove: %d markers, want 1", len(got))
	}
}

func TestScanMissingDir(t *testing.T) {
	got, err := Scan(filepath.Join(t.TempDir(), "nope"))
	if err != nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestDirOverrideAndDefault(t *testing.T) {
	t.Setenv(EnvDir, "/x/y")
	if d, _ := Dir(); d != "/x/y" {
		t.Fatalf("override ignored: %s", d)
	}
	t.Setenv(EnvDir, "")
	t.Setenv("XDG_STATE_HOME", "/state")
	t.Setenv("LOCALAPPDATA", `C:\Local`)
	t.Setenv("HOME", "/home/u")
	d, err := Dir()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(d) != "active" || filepath.Base(filepath.Dir(d)) != "agent-tag" {
		t.Fatalf("default marker dir %q must end in agent-tag/active", d)
	}
}
