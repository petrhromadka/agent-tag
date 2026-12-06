package authzen

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/petrhromadka/agent-tag/internal/safefile"
)

// Cache keeps decisions until they expire. Keys are Key values.
type Cache interface {
	Get(key string, now time.Time) (Decision, bool)
	Put(key string, d Decision, expires time.Time)
}

// DefaultCacheEntries is the size of a MemCache made with 0.
const DefaultCacheEntries = 4096

// MemCache is a Cache in memory, for a PEP that lives long (the gateway).
type MemCache struct {
	mu  sync.Mutex
	max int
	m   map[string]memEntry
}

type memEntry struct {
	d       Decision
	expires time.Time
}

// NewMemCache returns a cache of at most entries decisions (DefaultCacheEntries
// for 0). When it is full, expired entries go first, then all of them: a
// cache is allowed to forget.
func NewMemCache(entries int) *MemCache {
	if entries <= 0 {
		entries = DefaultCacheEntries
	}
	return &MemCache{max: entries, m: map[string]memEntry{}}
}

// Get returns a decision that has not expired.
func (c *MemCache) Get(key string, now time.Time) (Decision, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || !now.Before(e.expires) {
		delete(c.m, key)
		return Decision{}, false
	}
	return e.d, true
}

// Put keeps a decision until expires.
func (c *MemCache) Put(key string, d Decision, expires time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.m[key]; !ok && len(c.m) >= c.max {
		now := time.Now()
		for k, e := range c.m {
			if !now.Before(e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= c.max {
			clear(c.m)
		}
	}
	c.m[key] = memEntry{d: d, expires: expires}
}

// FileCache is a Cache in a directory, for a PEP that runs once per call (the
// hook): one file per key, mode 0600, holding the decision and when it
// expires. A file that cannot be read or has expired is no entry.
type FileCache struct{ Dir string }

type fileEntry struct {
	Expires time.Time `json:"expires"`
	Decision
}

// maxFileCacheEntries bounds the directory: past it, Put drops the expired
// files and, if that is not enough, all of them.
const maxFileCacheEntries = 2048

func (c FileCache) path(key string) string { return filepath.Join(c.Dir, key+".json") }

// Get returns a decision that has not expired.
func (c FileCache) Get(key string, now time.Time) (Decision, bool) {
	data, err := os.ReadFile(c.path(key))
	if err != nil || len(data) > maxResponseBytes {
		return Decision{}, false
	}
	var e fileEntry
	if json.Unmarshal(data, &e) != nil || !now.Before(e.Expires) {
		return Decision{}, false
	}
	return e.Decision, true
}

// Put keeps a decision until expires. A failure to write is ignored: the
// cache only saves a request.
func (c FileCache) Put(key string, d Decision, expires time.Time) {
	if c.Dir == "" {
		return
	}
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return
	}
	c.prune()
	data, err := json.Marshal(fileEntry{Expires: expires, Decision: d})
	if err != nil {
		return
	}
	_ = safefile.Write(c.path(key), data, 0o600)
}

func (c FileCache) prune() {
	files, err := safefile.List(c.Dir, "", ".json")
	if err != nil || len(files) < maxFileCacheEntries {
		return
	}
	now := time.Now()
	for _, f := range files {
		data, err := os.ReadFile(f)
		var e fileEntry
		if err != nil || json.Unmarshal(data, &e) != nil || !now.Before(e.Expires) {
			_ = os.Remove(f)
		}
	}
	if left, err := safefile.List(c.Dir, "", ".json"); err == nil && len(left) >= maxFileCacheEntries {
		for _, f := range left {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				return
			}
		}
	}
}
