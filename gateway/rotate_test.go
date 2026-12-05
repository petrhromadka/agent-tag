package gateway

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRotatingFileRotatesBySize(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gw.jsonl")
	rotations := 0
	f, err := OpenRotatingFile(RotateConfig{Path: path, MaxSize: 20, Keep: 2, OnRotate: func() { rotations++ }})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, line := range []string{"aaaaaaaaa\n", "bbbbbbbbb\n", "ccccccccc\n", "ddddddddd\n", "eeeeeeeee\n"} { // 10 bytes: two per file
		if _, err := f.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if got := readFile(t, path); got != "eeeeeeeee\n" {
		t.Errorf("current file %q", got)
	}
	if got := readFile(t, path+".1"); got != "ccccccccc\nddddddddd\n" {
		t.Errorf(".1 %q", got)
	}
	if got := readFile(t, path+".2"); got != "aaaaaaaaa\nbbbbbbbbb\n" {
		t.Errorf(".2 %q", got)
	}
	if rotations != 2 {
		t.Errorf("%d rotations, want 2", rotations)
	}
	// One more rotation drops the oldest: only Keep files are kept.
	for _, line := range []string{"fffffffff\n", "ggggggggg\n"} {
		_, _ = f.Write([]byte(line))
	}
	if got := readFile(t, path+".2"); got != "ccccccccc\nddddddddd\n" {
		t.Errorf(".2 after the third rotation: %q", got)
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Errorf(".3 exists: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, p := range []string{path, path + ".1", path + ".2"} {
			if st, err := os.Stat(p); err != nil || st.Mode().Perm() != 0o600 {
				t.Errorf("%s: %v %v, want mode 0600", p, st, err)
			}
		}
	}
}

func TestRotatingFileNeverSplitsOrDropsARecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.jsonl")
	f, err := OpenRotatingFile(RotateConfig{Path: path, MaxSize: 5, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	big := strings.Repeat("x", 50) + "\n" // larger than MaxSize: written whole into a file of its own
	for i := 0; i < 3; i++ {
		if n, err := f.Write([]byte(big)); err != nil || n != len(big) {
			t.Fatalf("write %d: %d, %v", i, n, err)
		}
	}
	if readFile(t, path) != big || readFile(t, path+".1") != big {
		t.Error("each oversized record must sit whole in a file of its own")
	}
}

func TestRotatingFileAppendsAfterRestartAndCountsExistingSize(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.jsonl")
	if err := os.WriteFile(path, []byte("old-old-old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenRotatingFile(RotateConfig{Path: path, MaxSize: 16, Keep: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _ = f.Write([]byte("new\n")) // 12 + 4 = 16: fits
	if got := readFile(t, path); got != "old-old-old\nnew\n" {
		t.Errorf("not appended: %q", got)
	}
	_, _ = f.Write([]byte("next\n")) // would pass 16: rotates first
	if readFile(t, path) != "next\n" || readFile(t, path+".1") != "old-old-old\nnew\n" {
		t.Errorf("the size of the existing file was not counted")
	}
}

func TestRotatingFileReopenAfterExternalRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "gw.jsonl")
	f, err := OpenRotatingFile(RotateConfig{Path: path})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _ = f.Write([]byte("one\n"))
	moved := filepath.Join(dir, "gw.jsonl.moved")
	if runtime.GOOS == "windows" {
		// Windows cannot rename an open file: close it the way logrotate's copytruncate would not.
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Rename(path, moved); err != nil {
		t.Fatal(err)
	}
	if err := f.Reopen(); err != nil {
		t.Fatal(err)
	}
	_, _ = f.Write([]byte("two\n"))
	if readFile(t, moved) != "one\n" || readFile(t, path) != "two\n" {
		t.Errorf("moved %q, current %q", readFile(t, moved), readFile(t, path))
	}
}

func TestRotatingFileConcurrentWritersKeepEveryRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "gw.jsonl")
	f, err := OpenRotatingFile(RotateConfig{Path: path, MaxSize: 4096, Keep: 100})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				_, _ = f.Write([]byte(strings.Repeat("r", 30) + "\n"))
			}
		}()
	}
	wg.Wait()
	_ = f.Close()
	total := 0
	matches, _ := filepath.Glob(path + "*")
	for _, m := range matches {
		for _, line := range strings.Split(strings.TrimSuffix(readFile(t, m), "\n"), "\n") {
			if line != strings.Repeat("r", 30) {
				t.Errorf("%s has a damaged line %q", m, line)
			}
			total++
		}
	}
	if total != 800 {
		t.Errorf("%d records in %d files, want 800", total, len(matches))
	}
}

func TestRotatingFileRotationFailureKeepsWriting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a directory that cannot be renamed into; Windows semantics differ")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "gw.jsonl")
	// Make Path.1 a non-empty directory: renaming a file onto it fails.
	if err := os.MkdirAll(filepath.Join(path+".1", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	var errs []error
	f, err := OpenRotatingFile(RotateConfig{Path: path, MaxSize: 10, Keep: 1, OnError: func(e error) { errs = append(errs, e) }})
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, line := range []string{"aaaaaaaaa\n", "bbbbbbbbb\n", "ccccccccc\n"} {
		if _, err := f.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if got := readFile(t, path); got != "aaaaaaaaa\nbbbbbbbbb\nccccccccc\n" {
		t.Errorf("records were lost: %q", got)
	}
	if len(errs) != 1 {
		t.Errorf("%d errors reported, want one per failure streak: %v", len(errs), errs)
	}
}

func TestOpenRotatingFileChecks(t *testing.T) {
	if _, err := OpenRotatingFile(RotateConfig{}); err == nil {
		t.Error("no path accepted")
	}
	if _, err := OpenRotatingFile(RotateConfig{Path: "x", MaxSize: -1}); err == nil {
		t.Error("negative size accepted")
	}
	if _, err := OpenRotatingFile(RotateConfig{Path: filepath.Join(t.TempDir(), "missing", "gw.jsonl")}); err == nil {
		t.Error("a missing directory accepted")
	}
}
