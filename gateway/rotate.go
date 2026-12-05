package gateway

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
)

// DefaultLogKeep is the number of rotated log files kept when RotateConfig
// does not say.
const DefaultLogKeep = 5

// RotateConfig configures a RotatingFile.
type RotateConfig struct {
	// Path is the log file. It is created with mode 0600 and appended to.
	Path string
	// MaxSize is the size in bytes at which the file is rotated before the
	// next record is written; 0 never rotates by size (Reopen still works).
	// A record is never split: the file may exceed MaxSize by up to one
	// record only when a single record is larger than MaxSize.
	MaxSize int64
	// Keep is the number of rotated files kept (Path.1 is the newest);
	// DefaultLogKeep when 0, and at least 1.
	Keep int
	// OnRotate is called after each rotation; OnError with a rotation that
	// failed. Both may be nil.
	OnRotate func()
	OnError  func(error)
}

// RotatingFile is an append-only log file that starts a new file when it
// would grow past a size. Path becomes Path.1, Path.1 becomes Path.2 and so
// on up to Keep files; the oldest is removed. It implements io.Writer and is
// safe for concurrent use.
//
// If a rotation fails (on Windows a log forwarder that holds the file open
// without allowing renames is the usual cause), the record is still written
// to the current file: a log record is never dropped for a rotation. The
// next record tries again, but the error is reported once per failure streak.
type RotatingFile struct {
	cfg RotateConfig

	mu     sync.Mutex
	f      *os.File
	size   int64
	failed bool
}

// OpenRotatingFile opens (creating it if needed) the log file.
func OpenRotatingFile(cfg RotateConfig) (*RotatingFile, error) {
	if cfg.Path == "" {
		return nil, errors.New("gateway: no log path")
	}
	if cfg.MaxSize < 0 {
		return nil, errors.New("gateway: negative log size")
	}
	if cfg.Keep <= 0 {
		cfg.Keep = DefaultLogKeep
	}
	r := &RotatingFile{cfg: cfg}
	if err := r.open(); err != nil {
		return nil, err
	}
	return r, nil
}

func (r *RotatingFile) open() error {
	f, err := os.OpenFile(r.cfg.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	r.f, r.size = f, st.Size()
	return nil
}

// Write implements io.Writer. p is one log record.
func (r *RotatingFile) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	if r.cfg.MaxSize > 0 && r.size > 0 && r.size+int64(len(p)) > r.cfg.MaxSize {
		if err := r.rotate(); err != nil {
			if !r.failed && r.cfg.OnError != nil {
				r.cfg.OnError(fmt.Errorf("rotating the log: %w", err))
			}
			r.failed = true
		} else {
			r.failed = false
			if r.cfg.OnRotate != nil {
				r.cfg.OnRotate()
			}
		}
	}
	n, err := r.f.Write(p)
	r.size += int64(n)
	return n, err
}

// rotate shifts the numbered files and reopens Path. The caller holds mu. On
// failure the current file stays open and in use.
func (r *RotatingFile) rotate() error {
	// Close first: Windows cannot rename an open file. If a step fails the
	// file is reopened, so that the writer always has a file.
	if err := r.f.Close(); err != nil {
		return err
	}
	r.f = nil
	err := r.shift()
	if oerr := r.open(); oerr != nil {
		return errors.Join(err, oerr)
	}
	return err
}

func (r *RotatingFile) shift() error {
	name := func(i int) string { return r.cfg.Path + "." + strconv.Itoa(i) }
	if err := os.Remove(name(r.cfg.Keep)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for i := r.cfg.Keep - 1; i >= 1; i-- {
		if err := os.Rename(name(i), name(i+1)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return os.Rename(r.cfg.Path, name(1))
}

// Reopen closes and opens Path again: after an external tool (logrotate) has
// moved the file away, the next record goes to a new file.
func (r *RotatingFile) Reopen() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f != nil {
		if err := r.f.Close(); err != nil {
			r.f = nil
			if oerr := r.open(); oerr != nil {
				return errors.Join(err, oerr)
			}
			return err
		}
		r.f = nil
	}
	return r.open()
}

// Close closes the file.
func (r *RotatingFile) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.f == nil {
		return nil
	}
	err := r.f.Close()
	r.f = nil
	return err
}
