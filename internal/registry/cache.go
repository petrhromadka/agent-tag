package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// Kinds of cached documents.
const (
	KindIndex  = "index"
	KindBundle = "bundle"
)

// Entry is one cached document: the signed index or bundle as fetched, and
// for an index the files it lists that this implementation uses.
type Entry struct {
	V        int               `json:"v"`
	Source   string            `json:"source"`
	Pulled   string            `json:"pulled"`
	Document string            `json:"document"`
	Files    map[string][]byte `json:"files,omitempty"`
}

// Cache is a directory of pulled documents, one file per kind and signing
// key, plus seq.json with the highest seq seen per kind and key. Its content
// is not trusted: every use verifies it again.
type Cache struct {
	Dir string
	// Mode is the permission of new files: 0600 for a user's cache, 0644
	// for the machine cache that every user reads.
	Mode os.FileMode
	// Check, when set, must accept the directory and every file before it is
	// read. The machine cache uses it to require administrator ownership.
	Check func(path string) error
}

const seqFile = "seq.json"

type cached struct {
	kind  string
	path  string
	entry Entry
	cache *Cache
}

func (c *Cache) entryPath(kind, fp string) string {
	return filepath.Join(c.Dir, kind+"-"+fp+".json")
}

// maxEntry caps a cache file read: a registry is at most maxRegistry bytes,
// base64 in the cache adds a third.
const maxEntry = 2 * maxRegistry

func (c *Cache) read(path string) ([]byte, error) {
	if c.Check != nil {
		if err := c.Check(path); err != nil {
			return nil, err
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := readMax(f, maxEntry)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return data, nil
}

// exists reports whether the cache directory exists, checking it when the
// cache requires administrator ownership.
func (c *Cache) exists() (bool, error) {
	if _, err := os.Lstat(c.Dir); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if c.Check != nil {
		if err := c.Check(c.Dir); err != nil {
			return false, err
		}
	}
	return true, nil
}

// entries reads every cached document, bundles first. A file that cannot be
// read is returned among the problems, so one damaged file does not hide the
// others (and a pull can still replace it).
func (c *Cache) entries() (out []cached, problems []error, err error) {
	if ok, err := c.exists(); !ok || err != nil {
		return nil, nil, err
	}
	for _, kind := range []string{KindBundle, KindIndex} {
		files, err := safefile.List(c.Dir, kind+"-", ".json")
		if err != nil {
			return nil, nil, err
		}
		for _, f := range files {
			e, err := c.load(f)
			if err != nil {
				problems = append(problems, fmt.Errorf("%w (pull that registry again, or delete the file)", err))
				continue
			}
			out = append(out, cached{kind: kind, path: f, entry: e, cache: c})
		}
	}
	return out, problems, nil
}

// lock serializes writers of the cache (a scheduled pull and a manual one);
// readers need no lock because every file is replaced atomically.
func (c *Cache) lock() (func(), error) {
	return safefile.Lock(filepath.Join(c.Dir, ".lock"), c.Mode)
}

func (c *Cache) load(path string) (Entry, error) {
	var e Entry
	data, err := c.read(path)
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(data, &e); err != nil || e.V != 1 || e.Document == "" {
		return e, fmt.Errorf("%s: not a registry cache entry", path)
	}
	return e, nil
}

// lookup returns the cached entry of a kind and key, if any.
func (c *Cache) lookup(kind, fp string) (*Entry, error) {
	path := c.entryPath(kind, fp)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	e, err := c.load(path)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (c *Cache) save(kind, fp string, e Entry) error {
	e.V = 1
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return safefile.Write(c.entryPath(kind, fp), append(data, '\n'), c.Mode)
}

// Sources returns the sources of every readable cached document, for a pull
// that refreshes everything.
func (c *Cache) Sources() ([]string, error) {
	all, _, err := c.entries()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range all {
		if e.entry.Source != "" {
			out = append(out, e.entry.Source)
		}
	}
	return out, nil
}

// seen returns the highest seq seen per "<kind>:<fingerprint>".
func (c *Cache) seen() (map[string]int64, error) {
	seen := map[string]int64{}
	path := filepath.Join(c.Dir, seqFile)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return seen, nil
	}
	data, err := c.read(path)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &seen); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return seen, nil
}

func (c *Cache) noteSeen(kind, fp string, seq int64) error {
	seen, err := c.seen()
	if err != nil {
		return err
	}
	if seq <= seen[kind+":"+fp] {
		return nil
	}
	seen[kind+":"+fp] = seq
	data, err := json.Marshal(seen)
	if err != nil {
		return err
	}
	return safefile.Write(filepath.Join(c.Dir, seqFile), append(data, '\n'), c.Mode)
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }
