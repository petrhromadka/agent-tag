package chain

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// Default checkpoint cadence: after this many records, or this long since the
// last checkpoint when a record is written (a log has no clock of its own).
const (
	DefaultEvery    = 100
	DefaultInterval = 5 * time.Minute
)

// Environment variables that set the cadence of the writers that have no flag
// of their own (the launch log and the action log).
const (
	EnvEvery    = "AGENT_TAG_CHECKPOINT_EVERY"
	EnvInterval = "AGENT_TAG_CHECKPOINT_INTERVAL"
)

// Options configure a log writer.
type Options struct {
	// Name is the log's name in its checkpoints: "launches", "actions" or
	// "gateway".
	Name string
	// Host is the machine's name, recorded in checkpoints.
	Host string
	// MaxSize rotates the log to Path.1 (Path.2 ... up to Keep) before a
	// record that would exceed it; 0 never rotates. Only Append rotates: the
	// gateway's RotatingFile does its own.
	MaxSize int64
	Keep    int
	// Signer signs checkpoints; nil means StoreSigner("") (the default state
	// directory).
	Signer SignerFunc
	// Every and Interval are the checkpoint cadence; 0 takes the environment
	// (EnvEvery, EnvInterval) and then DefaultEvery and DefaultInterval. A
	// negative Every turns checkpoints off.
	Every    int
	Interval time.Duration
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

func (o Options) every() int {
	if o.Every != 0 {
		return o.Every
	}
	if n, err := strconv.Atoi(os.Getenv(EnvEvery)); err == nil && n != 0 {
		return n
	}
	return DefaultEvery
}

func (o Options) interval() time.Duration {
	if o.Interval != 0 {
		return o.Interval
	}
	if d, err := time.ParseDuration(os.Getenv(EnvInterval)); err == nil && d > 0 {
		return d
	}
	return DefaultInterval
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o Options) signer() (Signer, error) {
	if o.Signer != nil {
		return o.Signer()
	}
	return defaultSigner()()
}

var (
	defaultMu   sync.Mutex
	defaultRoot string
)

// SetStoreRoot says which state directory the writers with no Signer of their
// own read their keys from; "" is the default directory. The commands call it
// when they open the store.
func SetStoreRoot(root string) {
	defaultMu.Lock()
	defaultRoot = root
	defaultMu.Unlock()
}

func defaultSigner() SignerFunc {
	defaultMu.Lock()
	root := defaultRoot
	defaultMu.Unlock()
	return StoreSigner(root)
}

// due reports whether a checkpoint is due: since is the number of records
// after the last checkpoint and last its time.
func (o Options) due(since uint64, last time.Time, rotated bool) bool {
	if o.every() < 0 || since == 0 {
		return false
	}
	return rotated || since >= uint64(o.every()) || last.IsZero() || o.now().Sub(last) >= o.interval() //nolint:gosec // every is positive here
}

// Append writes one record to the log at path, as the next link of its chain.
// build is given the link and returns the record's line (no newline); it runs
// under a lock that every writer of the log takes, so concurrent processes
// (an agent runs tool calls in parallel) keep one chain. The log is created
// with mode 0600 in a 0700 directory and rotated at MaxSize; the chain
// continues in the new file. When a checkpoint is due it is written after the
// record, to the log and to the checkpoints file. A machine with no key to
// sign with writes none, and that is not an error.
func Append(path string, o Options, build func(Link) ([]byte, error)) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	unlock, err := safefile.Lock(path+".lock", 0o600)
	if err != nil {
		return err
	}
	defer unlock()

	line, size, err := LastLine(path)
	if err != nil && !errors.Is(err, ErrTailTooLong) {
		return err
	}
	// A last line no writer of ours produces starts the chain over, which
	// Verify reports; losing the record would be worse.
	if line == nil && size == 0 {
		// The log is gone or empty: an external rotation moved it away.
		if line, _, err = LastLine(path + ".1"); err != nil && !errors.Is(err, ErrTailTooLong) {
			return err
		}
	}
	var st State
	if line != nil {
		st = StateOf(line)
	}
	rotated := false
	if o.MaxSize > 0 && size >= o.MaxSize {
		if err := shift(path, max(o.Keep, 1)); err != nil {
			return err
		}
		rotated, size = true, 0
	}
	l := st.Next()
	rec, err := build(l)
	if err != nil {
		return err
	}
	// A crash in the middle of a line leaves no newline: start a new line,
	// so that the damage stays one line.
	prefix, err := needsNewline(path, size)
	if err != nil {
		return err
	}
	if err := appendLine(path, append(prefix, rec...)); err != nil {
		return err
	}
	st = State{Seq: l.Seq, Head: Hash(rec)}

	cpPath := CheckpointPath(path)
	last, err := lastCheckpoint(cpPath)
	if err != nil {
		return err
	}
	since, at := st.Seq, time.Time{}
	if last != nil {
		if last.Seq <= st.Seq {
			since = st.Seq - last.Seq
		}
		at, _ = time.Parse(time.RFC3339Nano, last.Time)
	}
	if !o.due(since, at, rotated) {
		return nil
	}
	sg, err := o.signer()
	if err != nil {
		if errors.Is(err, ErrNoSigner) {
			return nil
		}
		return fmt.Errorf("checkpoint not written: %w", err)
	}
	_, cp, err := NewCheckpoint(sg, o.Name, o.Host, st, o.now())
	if err != nil {
		return err
	}
	if err := appendLine(path, cp); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cpPath), 0o700); err != nil {
		return err
	}
	return appendLine(cpPath, cp)
}

// needsNewline returns "\n" when the file has bytes and does not end in one.
func needsNewline(path string, size int64) ([]byte, error) {
	if size == 0 {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var b [1]byte
	if _, err := f.ReadAt(b[:], size-1); err != nil {
		return nil, err
	}
	if b[0] != '\n' {
		return []byte{'\n'}, nil
	}
	return nil, nil
}

// shift moves path to path.1, path.1 to path.2 and so on, keeping keep files.
func shift(path string, keep int) error {
	name := func(i int) string { return path + "." + strconv.Itoa(i) }
	if keep > 1 {
		if err := os.Remove(name(keep)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for i := keep - 1; i >= 1; i-- {
			if err := os.Rename(name(i), name(i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	if err := os.Rename(path, name(1)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Stream chains the records of a writer that owns its output, as the gateway
// does: the state is kept in memory, and the log's file is read only when the
// stream starts, so that a restart continues the chain. It is safe for
// concurrent use.
type Stream struct {
	o      Options
	cpPath string

	mu      sync.Mutex
	st      State
	cpSeq   uint64
	cpAt    time.Time
	rotated bool
}

// NewStream returns a stream that continues the chain of the log at path (an
// empty or missing log, and path "", start a new one). Checkpoints go to
// checkpoints/ next to the log; with path "" (standard output) they go to
// the stream only.
func NewStream(path string, o Options) (*Stream, error) {
	s := &Stream{o: o}
	if path == "" {
		return s, nil
	}
	st, err := StateOfFile(path)
	if err != nil && !errors.Is(err, ErrTailTooLong) {
		return nil, err
	}
	if st == (State{}) {
		if st, err = StateOfFile(path + ".1"); err != nil && !errors.Is(err, ErrTailTooLong) {
			return nil, err
		}
	}
	s.st = st
	s.cpPath = CheckpointPath(path)
	if last, err := lastCheckpoint(s.cpPath); err != nil {
		return nil, err
	} else if last != nil {
		s.cpSeq = last.Seq
		s.cpAt, _ = time.Parse(time.RFC3339Nano, last.Time)
	}
	return s, nil
}

// NoteRotation tells the stream that its log moved to a new file: a
// checkpoint is written with the next record.
func (s *Stream) NoteRotation() {
	s.mu.Lock()
	s.rotated = true
	s.mu.Unlock()
}

// Record builds the next record of the chain. build is given the link and
// returns the line (no newline). The caller must write the returned line, and
// cp (a checkpoint line, nil when none is due) after it, in this order and
// before the next call to Record, then call Checkpointed(cp) when it did.
func (s *Stream) Record(build func(Link) ([]byte, error)) (line, cp []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.st.Next()
	line, err = build(l)
	if err != nil {
		return nil, nil, err
	}
	s.st = State{Seq: l.Seq, Head: Hash(line)}
	since := s.st.Seq
	if s.cpSeq != 0 && s.cpSeq <= s.st.Seq {
		since = s.st.Seq - s.cpSeq
	}
	if !s.o.due(since, s.cpAt, s.rotated) {
		return line, nil, nil
	}
	sg, serr := s.o.signer()
	if serr != nil {
		// No key: the chain goes on unattested. Try again after another
		// full period rather than at every record.
		s.cpSeq, s.cpAt, s.rotated = s.st.Seq, s.o.now(), false
		return line, nil, nil
	}
	c, cpLine, err := NewCheckpoint(sg, s.o.Name, s.o.Host, s.st, s.o.now())
	if err != nil {
		return line, nil, err
	}
	s.st = State{Seq: c.Seq, Head: Hash(cpLine)}
	s.cpSeq, s.cpAt, s.rotated = c.Seq, s.o.now(), false
	return line, cpLine, nil
}

// Checkpointed copies a checkpoint the caller wrote to the log into the
// checkpoints file.
func (s *Stream) Checkpointed(cp []byte) error {
	if s.cpPath == "" || cp == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.cpPath), 0o700); err != nil {
		return err
	}
	return appendLine(s.cpPath, cp)
}

// ErrNothingToSeal reports a log with no chained record to put a checkpoint
// after.
var ErrNothingToSeal = errors.New("the log has no chained record to checkpoint")

// Seal writes a checkpoint of the log at path now, unless the last record is
// one already. It is for the logs that Append writes (the launch log and the
// action log): the gateway keeps its chain in memory, so a second writer
// would fork it. written says whether a checkpoint was added.
func Seal(path string, o Options) (written bool, err error) {
	unlock, err := safefile.Lock(path+".lock", 0o600)
	if err != nil {
		return false, err
	}
	defer unlock()
	line, _, err := LastLine(path)
	if err != nil {
		return false, err
	}
	if line == nil {
		return false, ErrNothingToSeal
	}
	if IsCheckpoint(line) {
		return false, nil
	}
	st := StateOf(line)
	if st.Seq == 0 {
		return false, ErrNothingToSeal
	}
	sg, err := o.signer()
	if err != nil {
		return false, err
	}
	_, cp, err := NewCheckpoint(sg, o.Name, o.Host, st, o.now())
	if err != nil {
		return false, err
	}
	if err := appendLine(path, cp); err != nil {
		return false, err
	}
	cpPath := CheckpointPath(path)
	if err := os.MkdirAll(filepath.Dir(cpPath), 0o700); err != nil {
		return true, err
	}
	return true, appendLine(cpPath, cp)
}
