package gateway

import (
	"errors"
	"sync"
	"time"
)

// Errors returned by NonceCache.Add.
var (
	// ErrReplay reports a nonce that was seen before within the window.
	ErrReplay = errors.New("nonce already used")
	// ErrNonceCacheFull reports a cache at capacity: a nonce that cannot be
	// remembered cannot be accepted, so the request fails closed.
	ErrNonceCacheFull = errors.New("nonce cache is full")
)

// DefaultMaxNonces is the default capacity of a NonceCache.
const DefaultMaxNonces = 1_000_000

// NonceCache remembers (key, nonce) pairs for a fixed time to refuse replays.
// It is held in memory, pruned by time on every use, bounded, and safe for
// concurrent use. Each gateway instance has its own cache: a replay sent to a
// different instance is not detected, so route one launch to one instance
// (sticky routing) or accept the freshness window as the bound.
type NonceCache struct {
	ttl time.Duration
	max int

	mu    sync.Mutex
	seen  map[string]int64 // pair -> expiry, Unix nanoseconds
	order []nonceEntry     // insertion order, which is expiry order
	head  int
}

type nonceEntry struct {
	pair string
	exp  int64
}

// NewNonceCache returns a cache that remembers a pair for ttl and holds at
// most limit pairs (DefaultMaxNonces when limit <= 0).
func NewNonceCache(ttl time.Duration, limit int) *NonceCache {
	if limit <= 0 {
		limit = DefaultMaxNonces
	}
	return &NonceCache{ttl: ttl, max: limit, seen: map[string]int64{}}
}

// Add records the pair (key, nonce) at time now. It returns ErrReplay when
// the pair is already remembered and ErrNonceCacheFull when no room is left
// after pruning expired pairs; in both cases nothing is recorded.
func (c *NonceCache) Add(key, nonce string, now time.Time) error {
	pair := key + ":" + nonce
	t := now.UnixNano()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(t)
	if _, ok := c.seen[pair]; ok {
		return ErrReplay
	}
	if len(c.seen) >= c.max {
		return ErrNonceCacheFull
	}
	exp := t + c.ttl.Nanoseconds()
	c.seen[pair] = exp
	c.order = append(c.order, nonceEntry{pair, exp})
	return nil
}

// Len returns the number of remembered pairs.
func (c *NonceCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// prune drops the pairs that expired at or before t. The caller holds mu.
func (c *NonceCache) prune(t int64) {
	for c.head < len(c.order) && c.order[c.head].exp <= t {
		e := c.order[c.head]
		if c.seen[e.pair] == e.exp {
			delete(c.seen, e.pair)
		}
		c.order[c.head] = nonceEntry{}
		c.head++
	}
	if c.head > 4096 && c.head > len(c.order)/2 {
		c.order = append([]nonceEntry(nil), c.order[c.head:]...)
		c.head = 0
	}
}
