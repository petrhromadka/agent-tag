package forward

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/petrhromadka/agent-tag/internal/chain"
	"github.com/petrhromadka/agent-tag/internal/connector"
	"github.com/petrhromadka/agent-tag/internal/siemfmt"
)

// fakeTarget records the events it accepts. It fails the send that would take
// it past failAfter accepted events, after accepting the events up to it.
type fakeTarget struct {
	got       []siemfmt.Event
	failAfter int // -1: never
	calls     int
}

func (f *fakeTarget) Send(_ context.Context, events []siemfmt.Event) (connector.Delivery, error) {
	f.calls++
	for i := range events {
		if f.failAfter >= 0 && len(f.got) >= f.failAfter {
			return connector.Delivery{Done: i}, errors.New("sink down")
		}
		f.got = append(f.got, events[i])
	}
	return connector.Delivery{Done: len(events)}, nil
}

func (f *fakeTarget) Check(context.Context) error { return nil }

// writer appends chained lines to a log the way the writers of agent-tag do.
type writer struct {
	t    *testing.T
	path string
	st   chain.State
}

func newWriter(t *testing.T, dir string) *writer {
	return &writer{t: t, path: filepath.Join(dir, "log.jsonl")}
}

// rec is the body of a record: a number n, and how many events it makes.
type rec struct {
	V      int    `json:"v"`
	Event  string `json:"event"`
	Time   string `json:"time"`
	N      int    `json:"n"`
	Events int    `json:"events,omitempty"`
	Seq    uint64 `json:"seq"`
	Prev   string `json:"prev"`
}

func (w *writer) add(n int, events int) string {
	w.t.Helper()
	l := w.st.Next()
	b, err := json.Marshal(rec{V: 1, Event: "x", Time: "2026-12-06T10:00:00Z", N: n, Events: events, Seq: l.Seq, Prev: l.Prev})
	if err != nil {
		w.t.Fatal(err)
	}
	w.append(string(b) + "\n")
	w.st = chain.State{Seq: l.Seq, Head: chain.Hash(b)}
	return string(b)
}

func (w *writer) append(s string) {
	w.t.Helper()
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		w.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		w.t.Fatal(err)
	}
}

// rotate moves the log to path.1 (and path.1 to path.2) and starts a new file;
// the chain goes on in it.
func (w *writer) rotate() {
	w.t.Helper()
	for i := 5; i >= 1; i-- {
		from := w.path
		if i > 1 {
			from = fmt.Sprintf("%s.%d", w.path, i-1)
		}
		if _, err := os.Stat(from); err == nil {
			if err := os.Rename(from, fmt.Sprintf("%s.%d", w.path, i)); err != nil {
				w.t.Fatal(err)
			}
		}
	}
}

func decode(line []byte) ([]siemfmt.Event, bool) {
	var r rec
	if json.Unmarshal(line, &r) != nil || r.Event != "x" {
		return nil, false
	}
	n := max(r.Events, 1)
	out := make([]siemfmt.Event, n)
	for i := range out {
		out[i] = siemfmt.Event{Kind: siemfmt.KindAction, Source: "test", Seq: r.Seq, Key: fmt.Sprintf("%d.%d", r.N, i), Time: time.Unix(1_700_000_000+int64(r.N), 0)}
	}
	return out, true
}

func newForwarder(t *testing.T, root string, w *writer, tg connector.EventTarget) *Forwarder {
	t.Helper()
	f := &Forwarder{
		Root: root, Name: "sink", Type: "fake", Target: tg, Batch: 3,
		Logs: []Log{{Name: "action", Path: w.path, Decode: decode}},
		Logf: func(format string, args ...any) { t.Logf(format, args...) },
	}
	if err := f.Open(); err != nil {
		t.Fatal(err)
	}
	return f
}

func keys(evs []siemfmt.Event) string {
	var ks []string
	for _, e := range evs {
		ks = append(ks, e.Key)
	}
	return strings.Join(ks, " ")
}

// Records are sent once across a failure and a restart.
func TestForwardResumesAfterFailureAndRestartWithoutDuplicates(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	for i := 1; i <= 10; i++ {
		w.add(i, 0)
	}
	tg := &fakeTarget{failAfter: 6}
	f := newForwarder(t, root, w, tg)
	res, err := f.Pump(context.Background())
	if err == nil || !strings.Contains(err.Error(), "sink down") {
		t.Fatalf("want the sink's error, got %v", err)
	}
	if res.Sent != 6 || len(tg.got) != 6 {
		t.Fatalf("sent %d, sink has %d, want 6", res.Sent, len(tg.got))
	}
	st, _, _ := Load(root, "sink")
	if st.LastError == "" || st.Logs["action"].Seq != 6 {
		t.Fatalf("state after the failure: %+v", st)
	}
	// 4 more records, a new process
	for i := 11; i <= 14; i++ {
		w.add(i, 0)
	}
	tg.failAfter = -1
	f2 := newForwarder(t, root, w, tg)
	res, err = f2.Pump(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 8 || len(tg.got) != 14 {
		t.Fatalf("second run sent %d, sink has %d, want 8 and 14", res.Sent, len(tg.got))
	}
	seen := map[uint64]bool{}
	for _, e := range tg.got {
		if seen[e.Seq] {
			t.Fatalf("seq %d was sent twice: %s", e.Seq, keys(tg.got))
		}
		seen[e.Seq] = true
	}
	for s := uint64(1); s <= 14; s++ {
		if !seen[s] {
			t.Errorf("seq %d was never sent", s)
		}
	}
	st, _, _ = Load(root, "sink")
	if st.LastError != "" || st.LastSuccess.IsZero() {
		t.Errorf("a success should clear the error: %+v", st)
	}
	// nothing new: nothing sent
	res, err = f2.Pump(context.Background())
	if err != nil || res.Sent != 0 {
		t.Fatalf("an idle pump sent %d, err %v", res.Sent, err)
	}
}

// A batch that ends inside a line that makes several events resumes inside it.
func TestForwardResumesInsideALine(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	w.add(1, 1)
	w.add(2, 4) // a verdict and three findings
	w.add(3, 1)
	tg := &fakeTarget{failAfter: 3}
	f := newForwarder(t, root, w, tg)
	if _, err := f.Pump(context.Background()); err == nil {
		t.Fatal("want the sink's error")
	}
	if got := keys(tg.got); got != "1.0 2.0 2.1" {
		t.Fatalf("first run sent %q", got)
	}
	tg.failAfter = -1
	f = newForwarder(t, root, w, tg)
	if _, err := f.Pump(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := keys(tg.got); got != "1.0 2.0 2.1 2.2 2.3 3.0" {
		t.Fatalf("after the restart the sink has %q", got)
	}
}

func TestForwardFollowsRotation(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	for i := 1; i <= 5; i++ {
		w.add(i, 0)
	}
	tg := &fakeTarget{failAfter: 3}
	f := newForwarder(t, root, w, tg)
	if _, err := f.Pump(context.Background()); err == nil {
		t.Fatal("want the sink's error")
	}
	// the log rotates while the cursor stands after seq 3, and goes on
	w.rotate()
	for i := 6; i <= 8; i++ {
		w.add(i, 0)
	}
	tg.failAfter = -1
	f = newForwarder(t, root, w, tg)
	res, err := f.Pump(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Sent != 5 || keys(tg.got) != "1.0 2.0 3.0 4.0 5.0 6.0 7.0 8.0" {
		t.Fatalf("sent %d, the sink has %q", res.Sent, keys(tg.got))
	}
	// a second rotation with the cursor at the end of path.1's successor
	w.rotate()
	w.add(9, 0)
	if res, err = f.Pump(context.Background()); err != nil || res.Sent != 1 {
		t.Fatalf("after the second rotation: sent %d, err %v", res.Sent, err)
	}
}

func breakOf(t *testing.T, err error) Break {
	t.Helper()
	var be *BreakError
	if !errors.As(err, &be) {
		t.Fatalf("want a chain break, got %v", err)
	}
	return be.Break
}

func TestForwardRefusesPastADeletedRecord(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	lines := make([]string, 0, 8)
	for i := 1; i <= 8; i++ {
		lines = append(lines, w.add(i, 0))
	}
	// delete record 5
	rest := append(append([]string{}, lines[:4]...), lines[5:]...)
	if err := os.WriteFile(w.path, []byte(strings.Join(rest, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tg := &fakeTarget{failAfter: -1}
	f := newForwarder(t, root, w, tg)
	res, err := f.Pump(context.Background())
	b := breakOf(t, err)
	if b.Seq != 6 || b.Log != "action" || !strings.Contains(b.Detail, "from 4 to 6") {
		t.Errorf("break %+v", b)
	}
	if res.Sent != 4 || keys(tg.got) != "1.0 2.0 3.0 4.0" {
		t.Errorf("the records before the break are sent, and only they: %q", keys(tg.got))
	}
	// it keeps refusing
	if _, err = f.Pump(context.Background()); err == nil {
		t.Fatal("a second run went on")
	}
	if got := len(tg.got); got != 4 {
		t.Fatalf("the sink has %d events", got)
	}
	st, _, _ := Load(root, "sink")
	if st.Break == nil || st.Break.Seq != 6 || st.LastError == "" {
		t.Errorf("the state does not report the break: %+v", st)
	}
	// a person looks and accepts: the rest follows, the break stays on record
	f = newForwarder(t, root, w, tg)
	f.AcceptBreak = true
	if _, err = f.Pump(context.Background()); err != nil {
		t.Fatal(err)
	}
	if keys(tg.got) != "1.0 2.0 3.0 4.0 6.0 7.0 8.0" {
		t.Errorf("after accepting: %q", keys(tg.got))
	}
	st, _, _ = Load(root, "sink")
	if st.Break == nil || !st.Break.Accepted {
		t.Errorf("an accepted break should stay on record: %+v", st.Break)
	}
}

func TestForwardRefusesAnEditedRecord(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	for i := 1; i <= 6; i++ {
		w.add(i, 0)
	}
	b, _ := os.ReadFile(w.path)
	edited := strings.Replace(string(b), `"n":3`, `"n":33`, 1)
	if err := os.WriteFile(w.path, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	tg := &fakeTarget{failAfter: -1}
	_, err := newForwarder(t, root, w, tg).Pump(context.Background())
	if bk := breakOf(t, err); bk.Seq != 4 || !strings.Contains(bk.Detail, "seq 3 was changed") {
		t.Errorf("break %+v", bk)
	}
	if len(tg.got) != 3 {
		t.Errorf("sent %d, want the 3 records before the break", len(tg.got))
	}
}

func TestForwardRefusesALogThatNoLongerHoldsTheCursorsLine(t *testing.T) {
	for name, damage := range map[string]func(w *writer){
		"truncated": func(w *writer) { _ = os.WriteFile(w.path, []byte{}, 0o600) },
		"replaced": func(w *writer) {
			*w = *newWriter(t, filepath.Dir(w.path))
			_ = os.Remove(w.path)
			for i := 1; i <= 8; i++ {
				w.add(100+i, 0)
			}
		},
		"rotated away before it was forwarded": func(w *writer) {
			// two files come and go between two runs: seq 6 to 8 are lost
			for i := 6; i <= 8; i++ {
				w.add(i, 0)
			}
			w.rotate()
			for i := 9; i <= 12; i++ {
				w.add(i, 0)
			}
			_ = os.Remove(w.path + ".1")
		},
	} {
		t.Run(name, func(t *testing.T) {
			root, w := t.TempDir(), newWriter(t, t.TempDir())
			for i := 1; i <= 5; i++ {
				w.add(i, 0)
			}
			tg := &fakeTarget{failAfter: -1}
			if _, err := newForwarder(t, root, w, tg).Pump(context.Background()); err != nil {
				t.Fatal(err)
			}
			damage(w)
			before := len(tg.got)
			_, err := newForwarder(t, root, w, tg).Pump(context.Background())
			b := breakOf(t, err)
			t.Logf("%s: %s", name, b.Detail)
			if len(tg.got) != before {
				t.Errorf("the forwarder sent %d more events past a break", len(tg.got)-before)
			}
			// a person accepts: what is newer than the cursor follows, nothing twice
			f := newForwarder(t, root, w, tg)
			f.AcceptBreak = true
			if _, err := f.Pump(context.Background()); err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, e := range tg.got {
				if seen[e.Key] {
					t.Errorf("event %s was sent twice", e.Key)
				}
				seen[e.Key] = true
			}
		})
	}
}

// The old file of a rotation is removed after the forwarder has read it to the
// end: the next file starts with the record after the cursor's line, which is
// no break.
func TestForwardGoesOnWhenTheRotatedFileIsGoneButNothingWasLost(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	for i := 1; i <= 5; i++ {
		w.add(i, 0)
	}
	tg := &fakeTarget{failAfter: -1}
	if _, err := newForwarder(t, root, w, tg).Pump(context.Background()); err != nil {
		t.Fatal(err)
	}
	w.rotate()
	_ = os.Remove(w.path + ".1")
	for i := 6; i <= 8; i++ {
		w.add(i, 0)
	}
	if _, err := newForwarder(t, root, w, tg).Pump(context.Background()); err != nil {
		t.Fatal(err)
	}
	if keys(tg.got) != "1.0 2.0 3.0 4.0 5.0 6.0 7.0 8.0" {
		t.Fatalf("sent %q", keys(tg.got))
	}
}

func TestForwardLeavesAPartialLineAlone(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	w.add(1, 0)
	full := w.add(2, 0)
	// the writer has written half of record 3
	l := w.st.Next()
	b, _ := json.Marshal(rec{V: 1, Event: "x", Time: "2026-12-06T10:00:00Z", N: 3, Seq: l.Seq, Prev: l.Prev})
	w.append(string(b[:20]))
	tg := &fakeTarget{failAfter: -1}
	f := newForwarder(t, root, w, tg)
	if _, err := f.Pump(context.Background()); err != nil || len(tg.got) != 2 {
		t.Fatalf("sent %d, err %v", len(tg.got), err)
	}
	w.append(string(b[20:]) + "\n")
	if _, err := f.Pump(context.Background()); err != nil || len(tg.got) != 3 {
		t.Fatalf("after the line was finished: sent %d, err %v", len(tg.got), err)
	}
	_ = full
}

func TestForwardUnchainedLogAndCheckpointsAndBlankLines(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	// a log from before the chain, a blank line, then the chain begins by naming the last line
	w.append(`{"v":1,"event":"x","time":"2026-12-06T10:00:00Z","n":1}` + "\n\n")
	w.append(`{"v":1,"event":"x","time":"2026-12-06T10:00:00Z","n":2}` + "\n")
	w.st = chain.StateOf([]byte(`{"v":1,"event":"x","time":"2026-12-06T10:00:00Z","n":2}`))
	w.add(3, 0)
	w.add(4, 0)
	tg := &fakeTarget{failAfter: -1}
	f := newForwarder(t, root, w, tg)
	if _, err := f.Pump(context.Background()); err != nil {
		t.Fatal(err)
	}
	if keys(tg.got) != "1.0 2.0 3.0 4.0" {
		t.Fatalf("sent %q", keys(tg.got))
	}
	w.add(5, 0)
	if _, err := f.Pump(context.Background()); err != nil || len(tg.got) != 5 {
		t.Fatalf("sent %d, err %v", len(tg.got), err)
	}
}

func TestForwardFromNowSendsOnlyWhatIsWrittenAfterwards(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	for i := 1; i <= 4; i++ {
		w.add(i, 0)
	}
	tg := &fakeTarget{failAfter: -1}
	f := newForwarder(t, root, w, tg)
	f.FromNow = true
	if _, err := f.Pump(context.Background()); err != nil || len(tg.got) != 0 {
		t.Fatalf("sent %d, err %v", len(tg.got), err)
	}
	w.add(5, 0)
	w.add(6, 0)
	f = newForwarder(t, root, w, tg)
	if _, err := f.Pump(context.Background()); err != nil {
		t.Fatal(err)
	}
	if keys(tg.got) != "5.0 6.0" {
		t.Fatalf("sent %q", keys(tg.got))
	}
}

func TestForwardResetSendsEverythingAgain(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	for i := 1; i <= 3; i++ {
		w.add(i, 0)
	}
	tg := &fakeTarget{failAfter: -1}
	f := newForwarder(t, root, w, tg)
	if _, err := f.Pump(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := f.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Pump(context.Background()); err != nil || len(tg.got) != 6 {
		t.Fatalf("sent %d, err %v", len(tg.got), err)
	}
}

func TestBehindCountsTheRecordsAfterTheCursor(t *testing.T) {
	root, w := t.TempDir(), newWriter(t, t.TempDir())
	for i := 1; i <= 5; i++ {
		w.add(i, 0)
	}
	tg := &fakeTarget{failAfter: 2}
	f := newForwarder(t, root, w, tg)
	f.Batch = 2
	if _, err := f.Pump(context.Background()); err == nil {
		t.Fatal("want the sink's error")
	}
	ls := f.State().Logs["action"]
	if n, _, err := Behind(w.path, ls); err != nil || n != 3 {
		t.Fatalf("behind %d, err %v, want 3", n, err)
	}
	w.rotate()
	w.add(6, 0)
	if n, _, err := Behind(w.path, ls); err != nil || n != 4 {
		t.Fatalf("after a rotation: behind %d, err %v, want 4", n, err)
	}
	if err := os.Remove(w.path + ".1"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Behind(w.path, ls); !errors.Is(err, ErrCursorLost) {
		t.Fatalf("want the cursor lost, got %v", err)
	}
}

func TestLockAllowsOneForwarderPerTarget(t *testing.T) {
	root := t.TempDir()
	unlock, err := Lock(root, "sink")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Lock(root, "sink"); err == nil || !strings.Contains(err.Error(), "already feeds") {
		t.Fatalf("a second lock: %v", err)
	}
	unlock()
	if unlock, err = Lock(root, "sink"); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := ValidName("../x"); err == nil {
		t.Error("a path is no target name")
	}
}

// A break in one log does not keep the other logs from being sent; the error
// comes after them.
func TestForwardSendsTheOtherLogsPastABreakInOne(t *testing.T) {
	root := t.TempDir()
	a, b := newWriter(t, t.TempDir()), newWriter(t, t.TempDir())
	for i := 1; i <= 6; i++ {
		a.add(i, 0)
		b.add(100+i, 0)
	}
	// delete record 3 of the first log
	raw, _ := os.ReadFile(a.path)
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	lines = append(lines[:2], lines[3:]...)
	if err := os.WriteFile(a.path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tg := &fakeTarget{failAfter: -1}
	f := &Forwarder{
		Root: root, Name: "sink", Type: "fake", Target: tg, Batch: 4,
		Logs: []Log{{Name: "launch", Path: a.path, Decode: decode}, {Name: "action", Path: b.path, Decode: decode}},
	}
	if err := f.Open(); err != nil {
		t.Fatal(err)
	}
	res, err := f.Pump(context.Background())
	if bk := breakOf(t, err); bk.Log != "launch" || bk.Seq != 4 {
		t.Errorf("break %+v", bk)
	}
	if res.PerLog["launch"] != 2 || res.PerLog["action"] != 6 {
		t.Errorf("sent %v, want the 2 records before the break and all 6 of the other log", res.PerLog)
	}
}
