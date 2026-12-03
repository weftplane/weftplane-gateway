package policy

import (
	"context"
	"sync"
	"time"
)

// Fetcher pulls compiled documents from Gate (runtimepolicy.v1, §5.9);
// the ConnectRPC client is the production implementation, tests inject a
// fake. Errors are wrapped into ErrUnavailable at the cache boundary —
// the fail-closed posture must not depend on fetcher error taxonomy.
type Fetcher interface {
	Fetch(ctx context.Context, releaseDigest string) (*Document, error)
}

// FetcherFunc adapts a function.
type FetcherFunc func(ctx context.Context, releaseDigest string) (*Document, error)

// Fetch implements Fetcher.
func (f FetcherFunc) Fetch(ctx context.Context, releaseDigest string) (*Document, error) {
	return f(ctx, releaseDigest)
}

const (
	// MaxStaleness is the staleness bound: a document older than this fails
	// closed. There is no fail-open path (§5.9).
	MaxStaleness = 30 * time.Second
	// NegativeTTL bounds how long a failed lookup is remembered before a
	// re-pull (unknown digest → deny policy-unavailable, §5.9).
	NegativeTTL = 10 * time.Second
)

type entry struct {
	doc        *Document
	fetchedAt  time.Time
	negative   bool
	negativeAt time.Time
}

// Cache is the per-replica policy cache: hot-path reads are in-memory
// (§3.4 latency budget), with a 30 s maximum staleness and negative
// caching of unknown digests. Postgres is not consulted on the hot path.
type Cache struct {
	fetcher Fetcher
	now     func() time.Time // injectable clock (§8.3 controllable-clock tests)

	mu      sync.RWMutex
	entries map[string]*entry
}

// NewCache builds a cache over the fetcher.
func NewCache(fetcher Fetcher) *Cache {
	return &Cache{fetcher: fetcher, now: time.Now, entries: map[string]*entry{}}
}

// SetClock overrides the clock (tests).
func (c *Cache) SetClock(now func() time.Time) { c.now = now }

// Get returns the compiled document for the release digest, re-pulling
// when the cached copy ages past the staleness bound. Missing/stale/failed
// ⇒ ErrUnavailable (fail closed): a request whose policy cannot be
// produced fresh is denied, never served from an over-age cache.
func (c *Cache) Get(ctx context.Context, releaseDigest string) (*Document, error) {
	c.mu.RLock()
	e, ok := c.entries[releaseDigest]
	c.mu.RUnlock()
	now := c.now()
	if ok {
		if e.negative {
			if now.Sub(e.negativeAt) < NegativeTTL {
				return nil, ErrUnavailable
			}
		} else if now.Sub(e.fetchedAt) < MaxStaleness {
			return e.doc, nil
		}
	}
	doc, err := c.fetcher.Fetch(ctx, releaseDigest)
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || doc == nil {
		// Negative-cache the failure; the previous copy is NOT served —
		// it is already past (or will not meet) the staleness bound.
		c.entries[releaseDigest] = &entry{negative: true, negativeAt: now}
		return nil, ErrUnavailable
	}
	if verr := doc.Validate(releaseDigest); verr != nil {
		c.entries[releaseDigest] = &entry{negative: true, negativeAt: now}
		return nil, ErrUnavailable
	}
	c.entries[releaseDigest] = &entry{doc: doc, fetchedAt: now}
	return doc, nil
}

// Invalidate drops the cached copy (opportunistic event-driven refresh:
// io.weftplane.policy.decided / release.reconciled trigger a re-pull on
// next Get, §5.9).
func (c *Cache) Invalidate(releaseDigest string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, releaseDigest)
}
