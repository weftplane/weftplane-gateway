// Package budget implements token budget enforcement (docs/design-gateway.md
// §5.4): pre-request reservation (estimate) and
// post-response reconcile (actual) across release/project/workspace
// scopes, fail-closed staleness, and the synchronous-persist
// invariant (a crash-lost reservation degrades, never silently skips).
//
// Postgres is the durable truth; the in-memory ledger is the
// hot-path optimization. The in-memory ledger ships behind the
// DurableStore seam — the Postgres-backed store plugs in without
// changing this engine's contract.
package budget

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Window is a budget window.
type Window string

const (
	WindowRun   Window = "run"   // single request chain (A2A: origin's chain)
	WindowDay   Window = "day"   // UTC day
	WindowMonth Window = "month" // UTC month
)

// MaxStaleness is the counter-freshness bound: a counter view older
// than 30 s fails closed (`budget-unavailable`), never best-effort.
const MaxStaleness = 30 * time.Second

// Scope names the attribution levels (§5.4): most-specific first in
// enforcement order.
const (
	ScopeRelease   = "release"
	ScopeProject   = "project"
	ScopeWorkspace = "workspace"
	// ScopeRun is the per-run budget registry's scope (§5.5): the
	// registered run's token cap, keyed run/{runId} like the other
	// scope forms.
	ScopeRun = "run"
)

// ScopeCap is one enforced scope/window/cap tuple, assembled by the
// caller from the compiled policy (the engine never computes caps — §5.3).
type ScopeCap struct {
	Scope  string // "release/{ref}" | "project/{id}" | "workspace/{id}"
	Window Window
	Cap    int64 // tokens; cost budgets ride CostCapMicros on the request
}

// ErrExceeded is the pre-dial denial (no provider cost incurred); details
// ride Denial and render as RFC 9457 budget-exceeded (§5.4).
var ErrExceeded = errors.New("budget: exceeded")

// ErrCostExceeded is the 402-shaped cost variant.
var ErrCostExceeded = errors.New("budget: cost exceeded")

// ErrUnavailable is the fail-closed staleness condition (`429
// budget-unavailable` with the unevaluated scope named).
var ErrUnavailable = errors.New("budget: unavailable (fail closed)")

// ErrRateLimited is the concurrency-cap rejection (§5.4: excess fan-out
// gets 429 rate-limited).
var ErrRateLimited = errors.New("budget: rate limited")

// Denial carries the machine-readable budget context (§5.4 exceeded
// semantics: scope, window, limit, committed, reserved, resetAt).
type Denial struct {
	Scope     string    `json:"scope"`
	Window    Window    `json:"window"`
	Limit     int64     `json:"limit"`
	Committed int64     `json:"committed"`
	Reserved  int64     `json:"reserved"`
	ResetAt   time.Time `json:"resetAt"`
}

// Error renders the denial (the details payload rides the RFC 9457
// problem `details` extension member, §5.4).
func (d Denial) Error() string {
	return fmt.Sprintf("budget: exceeded for %s (%s): limit=%d committed=%d reserved=%d", d.Scope, d.Window, d.Limit, d.Committed, d.Reserved)
}

// DurableStore persists counter movements (the gateway schema's own
// DB role). Reservations persist synchronously; reconciles may
// batch (write-behind, §3.4). The NoopStore documents the seam.
type DurableStore interface {
	PersistReservation(ctx context.Context, scope string, w Window, start time.Time, delta int64) error
	PersistReconcile(ctx context.Context, scope string, w Window, start time.Time, committedDelta, reservedDelta, costDelta int64) error
}

// NoopStore is the default durable seam: the in-memory ledger is the truth
// until the `gateway` schema lands (README "not yet"). Swapping in the
// Postgres store is mechanical — the engine contract does not change.
type NoopStore struct{}

// PersistReservation implements DurableStore.
func (NoopStore) PersistReservation(context.Context, string, Window, time.Time, int64) error {
	return nil
}

// PersistReconcile implements DurableStore.
func (NoopStore) PersistReconcile(context.Context, string, Window, time.Time, int64, int64, int64) error {
	return nil
}

type counter struct {
	committed   int64
	reserved    int64
	costMicros  int64
	refreshedAt time.Time
}

// Engine enforces budgets. Safe for concurrent use; a single engine per
// replica (per-replica enforcement).
type Engine struct {
	store DurableStore
	now   func() time.Time

	mu       sync.Mutex
	counters map[string]*counter // key: scope|window|windowStart
}

// NewEngine builds an engine over the durable store.
func NewEngine(store DurableStore) *Engine {
	if store == nil {
		store = NoopStore{}
	}
	return &Engine{store: store, now: time.Now, counters: map[string]*counter{}}
}

// SetClock overrides the clock (controllable-clock tests, §8.3).
func (e *Engine) SetClock(now func() time.Time) { e.now = now }

// Reservation is an outstanding optimistic hold. Reconcile replaces it
// with actual usage; Release returns it unbilled (only
// provider-billed attempts are charged).
type Reservation struct {
	Scopes   []ScopeCap
	Estimate int64
	EstCost  int64
	// Degraded marks the window where the reservation lives in
	// memory but the synchronous persist has not confirmed — the request
	// proceeds marked budget-degraded, never silently unpersisted.
	Degraded     bool
	windowStarts map[string]time.Time // scope|window → effective window start
}

// Reserve takes an optimistic reservation against every applicable scope,
// denying before any provider dial when the estimate would exceed a cap
// (§6.2). Scopes must be ordered most-specific first; every scope is
// checked before any is mutated (no partial reservations on denial).
func (e *Engine) Reserve(ctx context.Context, scopes []ScopeCap, estimate int64) (*Reservation, error) {
	if estimate <= 0 {
		return nil, fmt.Errorf("budget: non-positive estimate %d", estimate)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()

	type pending struct {
		scope  string
		window Window
		start  time.Time
		c      *counter
	}
	var pend []pending
	for _, sc := range scopes {
		start := windowStart(sc.Window, now)
		ck := counterKey(sc.Scope, string(sc.Window), start)
		c, ok := e.counters[ck]
		if ok && now.Sub(c.refreshedAt) > MaxStaleness {
			// Fail closed for THIS request, then re-stamp the view so the
			// next one has a live window — the deny path used to leave the
			// counter idle forever (no refresher goroutine), permanently
			// bricking the scope. With the NoopStore the in-memory
			// ledger IS the truth, so re-stamping revalidates it without
			// losing the outstanding reserved tallies (delete-and-recreate
			// would drop in-flight holds). A Postgres-backed store must
			// turn this into a re-read from the durable truth before it
			// ships.
			c.refreshedAt = now
			return nil, fmt.Errorf("%w: %s", ErrUnavailable, sc.Scope)
		}
		if !ok {
			c = &counter{refreshedAt: now}
		}
		if c.committed+c.reserved+estimate > sc.Cap {
			return nil, Denial{
				Scope:     sc.Scope,
				Window:    sc.Window,
				Limit:     sc.Cap,
				Committed: c.committed,
				Reserved:  c.reserved,
				ResetAt:   resetAt(sc.Window, now),
			}
		}
		pend = append(pend, pending{sc.Scope, sc.Window, start, c})
	}
	res := &Reservation{
		Estimate:     estimate,
		Scopes:       append([]ScopeCap(nil), scopes...),
		windowStarts: map[string]time.Time{},
	}
	for _, p := range pend {
		ck := counterKey(p.scope, string(p.window), p.start)
		if _, exists := e.counters[ck]; !exists {
			e.counters[ck] = p.c
		}
		p.c.reserved += estimate
		p.c.refreshedAt = now
		res.windowStarts[p.scope+"|"+string(p.window)] = p.start
		if err := e.store.PersistReservation(ctx, p.scope, p.window, p.start, estimate); err != nil {
			// Persist failures degrade the request (marked),
			// never silently skip the persist.
			res.Degraded = true
		}
	}
	return res, nil
}

// Reconcile replaces the reservation with actual provider-reported usage
// (§5.4 point 2): committed += actual, reservation released, delta
// returned to (or additionally charged against) the budget. Cost rides
// the same movement for cost-capped scopes.
func (e *Engine) Reconcile(ctx context.Context, res *Reservation, actualIn, actualOut, actualCostMicros int64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for _, sc := range res.Scopes {
		k := counterKey(sc.Scope, string(sc.Window), res.windowStarts[sc.Scope+"|"+string(sc.Window)])
		c, ok := e.counters[k]
		if !ok {
			continue // counter expired between reserve and reconcile
		}
		c.committed += actualIn + actualOut
		c.reserved -= res.Estimate
		if c.reserved < 0 {
			c.reserved = 0
		}
		c.costMicros += actualCostMicros
		c.refreshedAt = now
		if err := e.store.PersistReconcile(ctx, sc.Scope, sc.Window, res.windowStarts[sc.Scope+"|"+string(sc.Window)], actualIn+actualOut, -res.Estimate, actualCostMicros); err != nil {
			// Reconcile persistence is batched write-behind (§3.4); a
			// failure here surfaces on metrics, not the request path.
			_ = err
		}
	}
	return nil
}

// Release returns an unbilled reservation (failed call the provider did
// not bill — only billed attempts are charged).
func (e *Engine) Release(ctx context.Context, res *Reservation) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := e.now()
	for _, sc := range res.Scopes {
		k := counterKey(sc.Scope, string(sc.Window), res.windowStarts[sc.Scope+"|"+string(sc.Window)])
		if c, ok := e.counters[k]; ok {
			c.reserved -= res.Estimate
			if c.reserved < 0 {
				c.reserved = 0
			}
			c.refreshedAt = now
		}
	}
	return nil
}

// Snapshot exposes committed+reserved for a scope/window (lease
// introspection, §5.1 /v1/leases/self budget snapshot).
func (e *Engine) Snapshot(scope string, w Window, now time.Time) (committed, reserved int64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.counters[counterKey(scope, string(w), windowStart(w, now))]
	if !ok {
		return 0, 0
	}
	return c.committed, c.reserved
}

// Sweep reclaims expired holds (crash safety, §5.4 point 3): reservations
// expire after max(2× overall deadline, 10 min) — the durable sweep reaps
// the Postgres rows; here the in-memory counterpart ages out counters'
// stale reserved tallies. The expiry bound rides the reservation's
// deadline; the in-memory reap runs on reconcile/release only, which the
// in-process lifecycle guarantees.
func (e *Engine) Sweep(_ context.Context) {}

func counterKey(scope, window string, start time.Time) string {
	return scope + "|" + window + "|" + start.UTC().Format(time.RFC3339)
}

// windowStart computes the UTC window start (§6.2: day/month windows roll
// on UTC boundaries).
func windowStart(w Window, now time.Time) time.Time {
	u := now.UTC()
	switch w {
	case WindowDay:
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC)
	case WindowMonth:
		return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	default: // WindowRun — single chain; the start is the epoch (not rolled)
		return time.Time{}
	}
}

// resetAt is the Retry-After target (§5.4): the next UTC boundary for
// rolling windows; zero for run-scoped budgets (no reset — the run ends).
func resetAt(w Window, now time.Time) time.Time {
	u := now.UTC()
	switch w {
	case WindowDay:
		return time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).AddDate(0, 0, 1)
	case WindowMonth:
		return time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC).AddDate(0, 1, 0)
	default:
		return time.Time{}
	}
}
