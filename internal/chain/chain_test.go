package chain

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type rec struct {
	V    int    `json:"v"`
	Time string `json:"time"`
	N    int    `json:"n"`
	Seq  uint64 `json:"seq,omitempty"`
	Prev string `json:"prev,omitempty"`
}

func testSigner(t testing.TB, role string) Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return Signer{Role: role, Priv: priv}
}

// writeLog appends n records with a checkpoint every 'every' records.
func writeLog(t testing.TB, path string, n, every int, sg Signer, maxSize int64) {
	t.Helper()
	o := Options{Name: "launches", Every: every, Interval: time.Hour, MaxSize: maxSize, Keep: 30,
		Signer: func() (Signer, error) { return sg, nil }}
	for i := 1; i <= n; i++ {
		err := Append(path, o, func(l Link) ([]byte, error) {
			return json.Marshal(rec{V: 1, Time: time.Now().UTC().Format(time.RFC3339Nano), N: i, Seq: l.Seq, Prev: l.Prev})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func lines(t testing.TB, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(data), "\n"), "\n")
}

func put(t testing.TB, path string, ls []string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(strings.Join(ls, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func verify(t testing.TB, path string, sg Signer) *Result {
	t.Helper()
	o := VerifyOptions{Checkpoints: []string{CheckpointPath(path)}, Name: "launches"}
	if sg.Priv != nil {
		o.Trusted = map[string]ed25519.PublicKey{sg.Fingerprint(): sg.Public()}
	}
	res, err := Verify(Discover(path), o)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// first returns the first break, failing the test when there is none.
func first(t testing.TB, res *Result) Finding {
	t.Helper()
	if len(res.Breaks) == 0 {
		t.Fatalf("no break found; notes: %v", res.Notes)
	}
	return res.Breaks[0]
}

// bump changes the n of a record line without touching anything else.
func bump(line string) string {
	var r rec
	_ = json.Unmarshal([]byte(line), &r)
	return strings.Replace(line, fmt.Sprintf(`"n":%d`, r.N), fmt.Sprintf(`"n":%d`, r.N+1000), 1)
}

func TestIntactLogVerifies(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	writeLog(t, path, 25, 10, sg, 0)
	res := verify(t, path, sg)
	if len(res.Breaks) != 0 || res.Status() != "intact" {
		t.Fatalf("intact log: %s, breaks %v", res.Status(), res.Breaks)
	}
	// 25 records and a checkpoint after the 10th, the 20th and (for the first
	// record, as none had been written) the 1st.
	if res.Checkpoints == 0 || res.AttestedSeq == 0 {
		t.Errorf("no checkpoint counted: %+v", res)
	}
	if res.Unattested == 0 || res.Unattested > 10 {
		t.Errorf("unattested tail = %d, want the records after the last checkpoint", res.Unattested)
	}
}

func TestEditDeleteReorderTruncateAreFoundAtTheIndex(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	// No checkpoint inside the log (every 1000): the links alone must find
	// the edit, the deletion and the reordering.
	build := func(t *testing.T) (string, []string) {
		path := filepath.Join(t.TempDir(), "launches.jsonl")
		writeLog(t, path, 12, 1000, sg, 0)
		return path, lines(t, path)
	}
	// Records are lines[i] with seq i+1 except the first checkpoint the very
	// first Append wrote: find where seq 5 is.
	seqLine := func(t *testing.T, ls []string, seq uint64) int {
		for i, l := range ls {
			if f, _ := ParseFields([]byte(l)); f.Seq == seq && f.Event != EventCheckpoint {
				return i
			}
		}
		t.Fatalf("seq %d not found", seq)
		return -1
	}

	t.Run("edit", func(t *testing.T) {
		path, ls := build(t)
		i := seqLine(t, ls, 5)
		ls[i] = bump(ls[i])
		put(t, path, ls)
		b := first(t, verify(t, path, sg))
		if b.Kind != KindBrokenLink || b.Seq != 5 || b.Line != i+1 {
			t.Errorf("edit of seq 5: %+v, want broken-link at seq 5, line %d", b, i+1)
		}
	})
	t.Run("delete", func(t *testing.T) {
		path, ls := build(t)
		i := seqLine(t, ls, 5)
		put(t, path, append(ls[:i:i], ls[i+1:]...))
		b := first(t, verify(t, path, sg))
		if b.Kind != KindMissing || b.Seq != 5 {
			t.Errorf("delete of seq 5: %+v, want missing at seq 5", b)
		}
	})
	t.Run("reorder", func(t *testing.T) {
		path, ls := build(t)
		i := seqLine(t, ls, 5)
		ls[i], ls[i+1] = ls[i+1], ls[i]
		put(t, path, ls)
		res := verify(t, path, sg)
		b := first(t, res)
		if b.Kind != KindReordered || b.Seq != 5 {
			t.Errorf("swap of seq 5 and 6: %+v, want reordered at seq 5", b)
		}
		if len(res.Breaks) != 1 {
			t.Errorf("a swap is one finding, got %v", res.Breaks)
		}
	})
	t.Run("duplicate", func(t *testing.T) {
		path, ls := build(t)
		i := seqLine(t, ls, 5)
		ls = append(ls[:i+1:i+1], append([]string{ls[i]}, ls[i+1:]...)...)
		put(t, path, ls)
		b := first(t, verify(t, path, sg))
		if b.Kind != KindDuplicate || b.Seq != 5 {
			t.Errorf("duplicated seq 5: %+v", b)
		}
	})
	t.Run("a line added", func(t *testing.T) {
		path, ls := build(t)
		i := seqLine(t, ls, 5)
		ls = append(ls[:i+1:i+1], append([]string{`{"v":1,"n":99}`}, ls[i+1:]...)...)
		put(t, path, ls)
		b := first(t, verify(t, path, sg))
		if b.Kind != KindUnchained || b.Line != i+2 {
			t.Errorf("record without seq: %+v, want unchained-record at line %d", b, i+2)
		}
	})
}

func TestTruncationIsFoundThroughTheCheckpointsFile(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	writeLog(t, path, 30, 10, sg, 0)
	full := verify(t, path, sg)
	if len(full.Breaks) != 0 {
		t.Fatal(full.Breaks)
	}
	ls := lines(t, path)
	// Cut the log to its first 15 lines: the checkpoints file still says more.
	put(t, path, ls[:15])
	res := verify(t, path, sg)
	b := first(t, res)
	if b.Kind != KindTruncated {
		t.Fatalf("truncated log: %+v", b)
	}
	if last := res.LastSeq; b.Seq != last+1 {
		t.Errorf("truncation reported at seq %d, want %d (the first record that is gone)", b.Seq, last+1)
	}
	// Cutting off the tail of the log and the checkpoints file removes the
	// evidence: the log is shorter but intact, and the missing tail is a note.
	cps := CheckpointPath(path)
	put(t, cps, lines(t, cps)[:1])
	res = verify(t, path, sg)
	if len(res.Breaks) != 0 {
		t.Errorf("a log cut together with its checkpoints is intact but unattested, got breaks %v", res.Breaks)
	}
	if res.Unattested == 0 {
		t.Errorf("want the unattested tail reported: %+v", res)
	}
}

func TestChainRewrittenWithoutTheKeyIsCaught(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	writeLog(t, path, 25, 10, sg, 0)
	// Edit record seq 3 and recompute every prev after it: the links are
	// consistent again, the checkpoints are not.
	ls := lines(t, path)
	var prev string
	for i, l := range ls {
		f, _ := ParseFields([]byte(l))
		if f.Seq == 3 {
			l = bump(l)
		}
		if f.Seq > 3 {
			l = strings.Replace(l, `"prev":"`+f.Prev+`"`, `"prev":"`+prev+`"`, 1)
		}
		ls[i], prev = l, Hash([]byte(l))
	}
	put(t, path, ls)
	res := verify(t, path, sg)
	var found bool
	for _, b := range res.Breaks {
		if b.Kind == KindCheckpoint || b.Kind == KindInvalidCP {
			found = true
		}
	}
	if !found {
		t.Errorf("a rewritten chain should fail a checkpoint, got %v", res.Breaks)
	}
}

func TestWrongSigner(t *testing.T) {
	sg, other := testSigner(t, RoleDevice), testSigner(t, RoleOwner)
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	writeLog(t, path, 12, 5, sg, 0)
	res := verify(t, path, other)
	b := first(t, res)
	if b.Kind != KindWrongSigner || !strings.Contains(b.Detail, sg.Fingerprint()) {
		t.Errorf("checkpoints of another key: %+v", b)
	}
	// Not asking which key is trusted checks only that the signatures hold.
	res, err := Verify(Discover(path), VerifyOptions{Checkpoints: []string{CheckpointPath(path)}})
	if err != nil || len(res.Breaks) != 0 {
		t.Errorf("signatures alone: %v %v", err, res.Breaks)
	}
}

func TestUnchainedLogIsNotAnError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	old := `{"v":1,"event":"start","time":"2026-01-01T00:00:00Z"}` + "\n" + `{"v":1,"event":"stop","time":"2026-01-01T00:00:01Z"}` + "\n"
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Verify([]string{path}, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status() != "unchained" || len(res.Breaks) != 0 || res.Unchained != 2 {
		t.Errorf("old log: %s, %d unchained, breaks %v", res.Status(), res.Unchained, res.Breaks)
	}
	// The chain starts after the old records and binds them.
	sg := testSigner(t, RoleDevice)
	writeLog(t, path, 4, 100, sg, 0)
	res = verify(t, path, sg)
	if len(res.Breaks) != 0 || res.Unchained != 2 || res.Chained < 4 {
		t.Errorf("old records then a chain: %s %+v", res.Status(), res.Breaks)
	}
	// The last old record is bound by the chain; the ones before it only
	// through it.
	ls := lines(t, path)
	ls[1] = strings.Replace(ls[1], "stop", "stopx", 1)
	put(t, path, ls)
	if b := first(t, verify(t, path, sg)); b.Kind != KindBrokenLink {
		t.Errorf("an old record changed after the chain began: %+v", b)
	}
}

func TestRotationContinuesTheChain(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	writeLog(t, path, 60, 7, sg, 1500)
	files := Discover(path)
	if len(files) < 3 {
		t.Fatalf("expected the log to rotate, got files %v", files)
	}
	res := verify(t, path, sg)
	if len(res.Breaks) != 0 {
		t.Fatalf("rotated chain: %v", res.Breaks)
	}
	if res.FirstSeq != 1 || res.LastSeq < 60 {
		t.Errorf("chain across %d files runs seq %d..%d", len(files), res.FirstSeq, res.LastSeq)
	}
	// Remove a rotated file in the middle.
	if len(files) >= 3 {
		if err := os.Remove(files[1]); err != nil {
			t.Fatal(err)
		}
		if b := first(t, verify(t, path, sg)); b.Kind != KindMissing {
			t.Errorf("a missing rotated file: %+v", b)
		}
	}
}

func TestConcurrentWritersKeepOneChain(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			writeLog(t, path, 20, 9, sg, 0)
		}()
	}
	wg.Wait()
	if res := verify(t, path, sg); len(res.Breaks) != 0 || res.Chained < 120 {
		t.Errorf("concurrent writers: %d chained, breaks %v", res.Chained, res.Breaks)
	}
}

func TestStreamContinuesAcrossRestartAndRotation(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	path := filepath.Join(t.TempDir(), "gateway.jsonl")
	o := Options{Name: "gateway", Every: 4, Interval: time.Hour, Signer: func() (Signer, error) { return sg, nil }}
	write := func(s *Stream, n int) {
		for i := range n {
			line, cp, err := s.Record(func(l Link) ([]byte, error) {
				return json.Marshal(rec{V: 1, Time: "2026-01-01T00:00:00Z", N: i, Seq: l.Seq, Prev: l.Prev})
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := appendLine(path, line); err != nil {
				t.Fatal(err)
			}
			if cp != nil {
				if err := appendLine(path, cp); err != nil {
					t.Fatal(err)
				}
				if err := s.Checkpointed(cp); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	s, err := NewStream(path, o)
	if err != nil {
		t.Fatal(err)
	}
	write(s, 9)
	// A restart, then an external rotation and more records.
	s, err = NewStream(path, o)
	if err != nil {
		t.Fatal(err)
	}
	write(s, 5)
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	s.NoteRotation()
	write(s, 6)
	res, err := Verify(Discover(path), VerifyOptions{Checkpoints: []string{CheckpointPath(path)}, Name: "gateway", Trusted: map[string]ed25519.PublicKey{sg.Fingerprint(): sg.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Breaks) != 0 || res.FirstSeq != 1 {
		t.Errorf("stream chain: %v, first seq %d", res.Breaks, res.FirstSeq)
	}
	// The first record after the rotation is followed by a checkpoint.
	ls := lines(t, path)
	if f, _ := ParseFields([]byte(ls[1])); f.Event != EventCheckpoint {
		t.Errorf("the record after a rotation should be followed by a checkpoint, got %s", ls[1])
	}
}

func TestSealAndNoSigner(t *testing.T) {
	sg := testSigner(t, RoleOwner)
	path := filepath.Join(t.TempDir(), "actions.jsonl")
	// A machine without a key writes a chain and no checkpoint.
	o := Options{Name: "actions", Every: 2, Signer: func() (Signer, error) { return Signer{}, ErrNoSigner }}
	for i := range 5 {
		if err := Append(path, o, func(l Link) ([]byte, error) { return json.Marshal(rec{V: 1, N: i, Seq: l.Seq, Prev: l.Prev}) }); err != nil {
			t.Fatal(err)
		}
	}
	res, err := Verify(Discover(path), VerifyOptions{})
	if err != nil || len(res.Breaks) != 0 || res.Checkpoints != 0 {
		t.Fatalf("no signer: %v %v %+v", err, res.Breaks, res)
	}
	o.Signer = func() (Signer, error) { return sg, nil }
	if ok, err := Seal(path, o); err != nil || !ok {
		t.Fatalf("seal: %v %v", ok, err)
	}
	if ok, err := Seal(path, o); err != nil || ok {
		t.Errorf("a second seal changes nothing: %v %v", ok, err)
	}
	res, err = Verify(Discover(path), VerifyOptions{Checkpoints: []string{CheckpointPath(path)}, Name: "actions"})
	if err != nil || len(res.Breaks) != 0 || res.Checkpoints != 1 || res.Unattested != 0 {
		t.Errorf("sealed log: %v %v %+v", err, res.Breaks, res)
	}
}

func TestCheckpointCannotBeAltered(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	_, line, err := NewCheckpoint(sg, "launches", "h", State{Seq: 7, Head: strings.Repeat("a", 64)}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	c, err := ParseCheckpoint(line)
	if err != nil || c.VerifySignature() != nil {
		t.Fatalf("fresh checkpoint: %v %v", err, c.VerifySignature())
	}
	for name, mut := range map[string]func([]byte) []byte{
		"covers": func(b []byte) []byte { return bytes.Replace(b, []byte(`"covers":7`), []byte(`"covers":6`), 1) },
		"head": func(b []byte) []byte {
			return bytes.Replace(b, []byte(strings.Repeat("a", 64)), []byte(strings.Repeat("b", 64)), 1)
		},
		"member": func(b []byte) []byte { return bytes.Replace(b, []byte(`{"v":1`), []byte(`{"extra":1,"v":1`), 1) },
		"space":  func(b []byte) []byte { return bytes.Replace(b, []byte(`"v":1,`), []byte(`"v": 1,`), 1) },
	} {
		c, err := ParseCheckpoint(mut(bytes.Clone(line)))
		if err == nil && c.VerifySignature() == nil {
			t.Errorf("%s: an altered checkpoint verified", name)
		}
	}
}

// The cost of a record does not grow with the log: only its last line is
// read. The limit is generous (a loaded CI runner, a slow disk); a version that
// read the whole log would need seconds for the second half.
func TestCostPerRecordIsBounded(t *testing.T) {
	sg := testSigner(t, RoleDevice)
	path := filepath.Join(t.TempDir(), "launches.jsonl")
	o := Options{Name: "launches", Every: 100, Interval: time.Hour, Signer: func() (Signer, error) { return sg, nil }}
	build := func(l Link) ([]byte, error) {
		return json.Marshal(rec{V: 1, Time: "2026-12-06T10:00:00.000000000Z", N: 1, Seq: l.Seq, Prev: l.Prev})
	}
	batch := func(n int) time.Duration {
		start := time.Now()
		for range n {
			if err := Append(path, o, build); err != nil {
				t.Fatal(err)
			}
		}
		return time.Since(start) / time.Duration(n)
	}
	batch(5000) // a log of some size
	if per := batch(500); per > 20*time.Millisecond {
		t.Errorf("one record costs %v in a log of 5000 records; want a few hundred microseconds", per)
	} else {
		t.Logf("one record costs %v (lock, last line, hash, write, a checkpoint every 100)", per)
	}
}

// BenchmarkAppend is the cost of one chained record: lock, read the end of
// the log, hash, write, and, every 100th record, sign a checkpoint. It stays
// flat as the log grows because only the last line is read.
func BenchmarkAppend(b *testing.B) {
	for _, size := range []int{0, 20000} {
		b.Run(fmt.Sprintf("log_of_%d_records", size), func(b *testing.B) {
			sg := testSigner(b, RoleDevice)
			path := filepath.Join(b.TempDir(), "launches.jsonl")
			o := Options{Name: "launches", Interval: time.Hour, Signer: func() (Signer, error) { return sg, nil }}
			build := func(l Link) ([]byte, error) {
				return json.Marshal(rec{V: 1, Time: "2026-12-06T10:00:00.000000000Z", N: 1, Seq: l.Seq, Prev: l.Prev})
			}
			for range size {
				if err := Append(path, Options{Name: "launches", Every: -1}, build); err != nil {
					b.Fatal(err)
				}
			}
			b.ResetTimer()
			for range b.N {
				if err := Append(path, o, build); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	sg := testSigner(b, RoleDevice)
	path := filepath.Join(b.TempDir(), "launches.jsonl")
	writeLog(b, path, 5000, 100, sg, 0)
	b.ResetTimer()
	for range b.N {
		if res := verify(b, path, sg); len(res.Breaks) != 0 {
			b.Fatal(res.Breaks)
		}
	}
}
