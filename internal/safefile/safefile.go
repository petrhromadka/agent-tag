// Package safefile writes files atomically, lists directories without glob
// patterns, and takes exclusive file locks, the same way on every operating
// system.
package safefile

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Write writes data to path atomically: a temporary file in the same
// directory, then a rename, so a reader never sees a half-written file. The
// directory is created when missing. mode is applied where the OS supports it.
func Write(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the directory also holds public files (tags, registries); a secret is protected by its own file mode
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_ = tmp.Chmod(mode) // best effort: not supported on Windows
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// On Windows a rename over a file fails while another process has it
	// open (a concurrent reader); that lasts milliseconds, so retry briefly.
	for i := 0; ; i++ {
		err = os.Rename(tmp.Name(), path)
		if err == nil || i == 20 {
			return err
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// List returns the regular files in dir whose names start with prefix and end
// with suffix, sorted by name. A missing directory is empty. Unlike
// filepath.Glob it treats every character of dir literally, so a directory
// such as "home[1]" is not misread as a pattern.
func List(dir, prefix, suffix string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		name := e.Name()
		if e.Type().IsRegular() && strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) &&
			len(name) > len(prefix)+len(suffix) {
			out = append(out, filepath.Join(dir, name))
		}
	}
	sort.Strings(out)
	return out, nil
}

// Lock takes an exclusive lock on the file at path, creating it when missing,
// and waits while another process holds it. The returned function releases
// it. The lock is advisory: it orders cooperating writers.
func Lock(path string, mode os.FileMode) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // the directory also holds public files (tags, registries); a secret is protected by its own file mode
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, mode)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = unlockFile(f)
		f.Close()
	}, nil
}

// ErrLocked reports that another process holds a lock TryLock asked for.
var ErrLocked = errors.New("locked by another process")

// TryLock is Lock without waiting: it fails with ErrLocked while another
// process holds the lock.
func TryLock(path string, mode os.FileMode) (unlock func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, mode)
	if err != nil {
		return nil, err
	}
	if err := tryLockFile(f); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		_ = unlockFile(f)
		f.Close()
	}, nil
}
