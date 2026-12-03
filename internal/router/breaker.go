package router

import (
	"errors"
	"sync"
	"time"
)

// Breaker thresholds (§5.2): 5 consecutive transport/5xx failures open
// the per-(provider, region) circuit for 30 s; one probe then tests
// recovery (half-open). 4xx rejections never count — they are request
// errors, not provider health.
const (
	breakerThreshold = 5
	breakerOpenFor   = 30 * time.Second
)

// breakerKey identifies the circuit: (provider, region).
type breakerKey string

func breakerKeyOf(c Candidate) breakerKey { return breakerKey(c.Provider + "|" + c.Region) }

type breaker struct {
	failures  int
	openUntil time.Time
	probing   bool
}

// Breakers is the per-replica circuit-breaker set (per-process
// view). Safe for concurrent use.
type Breakers struct {
	mu  sync.Mutex
	m   map[breakerKey]*breaker
	now func() time.Time
}

// NewBreakers builds an empty breaker set.
func NewBreakers() *Breakers {
	return &Breakers{m: map[breakerKey]*breaker{}, now: time.Now}
}

// SetClock overrides the clock (tests).
func (b *Breakers) SetClock(now func() time.Time) { b.now = now }

// Open reports whether the circuit blocks dialing. In half-open state
// exactly one caller probes: Open flips to true for the others until the
// probe's Record arrives.
func (b *Breakers) Open(k breakerKey) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	br, ok := b.m[k]
	if !ok {
		return false
	}
	now := b.now()
	if now.Before(br.openUntil) {
		return true
	}
	if br.probing {
		return true // a probe is already in flight
	}
	if br.failures >= breakerThreshold {
		br.probing = true // this caller becomes the half-open probe
	}
	return false
}

// Record feeds one dial outcome into the circuit.
func (b *Breakers) Record(k breakerKey, success bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if success {
		delete(b.m, k)
		return
	}
	br := b.m[k]
	if br == nil {
		br = &breaker{}
		b.m[k] = br
	}
	br.probing = false
	br.failures++
	if br.failures >= breakerThreshold {
		br.openUntil = b.now().Add(breakerOpenFor)
	}
}

// Default concurrency caps (§7.5: 10 concurrent in-flight provider calls
// per release, policy-overridable; the workspace cap guards fan-out).
const (
	DefaultConcurrentPerRelease   = 10
	DefaultConcurrentPerWorkspace = 50
)

// ConcurrencyGuard bounds in-flight routed requests per release and per
// workspace (§5.4: excess fan-out gets 429 rate-limited, never queued).
// Caps are per-replica. Safe for concurrent use.
type ConcurrencyGuard struct {
	mu         sync.Mutex
	releases   map[string]int
	workspaces map[string]int
}

// NewConcurrencyGuard builds the guard.
func NewConcurrencyGuard() *ConcurrencyGuard {
	return &ConcurrencyGuard{releases: map[string]int{}, workspaces: map[string]int{}}
}

// Acquire takes one slot against both caps; the returned func releases
// them. ErrRateLimited when either cap is full.
func (g *ConcurrencyGuard) Acquire(release, workspace string, releaseCap, workspaceCap int) (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.releases[release]+1 > releaseCap {
		return nil, errors.New("concurrency: release cap")
	}
	if g.workspaces[workspace]+1 > workspaceCap {
		return nil, errors.New("concurrency: workspace cap")
	}
	g.releases[release]++
	g.workspaces[workspace]++
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.releases[release] > 0 {
			g.releases[release]--
		}
		if g.workspaces[workspace] > 0 {
			g.workspaces[workspace]--
		}
	}, nil
}
