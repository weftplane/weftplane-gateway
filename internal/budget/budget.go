// Package budget implements token budget enforcement (docs/design-gateway.md
// §5.4): pre-request reservation (estimate) and
// post-response reconcile (actual) across release/project/workspace
// scopes, fail-closed staleness, and the synchronous-persist
// invariant (a crash-lost reservation degrades, never silently skips).
//
// Postgres is the durable truth; the in-memory ledger is the
// hot-path optimization. The gateway schema store (outbox.Store) is the
// DurableStore implementation; NoopStore is the explicit no-Postgres
// posture.
package budget

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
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

// ReservationTTL bounds an outstanding hold's life for crash recovery
// (§5.4 point 3): the sweep reclaims holds older than this bound.
const ReservationTTL = 10 * time.Minute

// CounterState is one durable counter row.
type CounterState struct {
	Committed  int64
	Reserved   int64
	CostMicros int64
	ReservedAt time.Time
}

// DurableStore persists counter movements (the gateway schema's own
// DB role) and reads durable truth back on cold or stale counters.
// Reservations persist synchronously; reconciles ride the same path.
type DurableStore interface {
	PersistReservation(ctx context.Context, scope string, w Window, start time.Time, delta int64) error
	PersistReconcile(ctx context.Context, scope string, w Window, start time.Time, inDelta, outDelta, reservedDelta, costDelta int64) error
	LoadCounter(ctx context.Context, scope string, w Window, start time.Time) (CounterState, bool, error)
	SweepReservations(ctx context.Context, olderThan time.Time) (int64, error)
}

// NoopStore is the explicit no-Postgres posture: the in-memory ledger is
// the truth, LoadCounter reports no durable row, and SweepReservations
// reclaims nothing.
type NoopStore struct{}

// PersistReservation implements DurableStore.
func (NoopStore) PersistReservation(context.Context, string, Window, time.Time, int64) error {
	return nil
}

// PersistReconcile implements DurableStore.
func (NoopStore) PersistReconcile(context.Context, string, Window, time.Time, int64, int64, int64, int64) error {
	return nil
}

// LoadCounter implements DurableStore.
func (NoopStore) LoadCounter(context.Context, string, Window, time.Time) (CounterState, bool, error) {
	return CounterState{}, false, nil
}

// SweepReservations implements DurableStore.
func (NoopStore) SweepReservations(context.Context, time.Time) (int64, error) {
	return 0, nil
}

type counter struct {
	committed   int64
	reserved    int64
	costMicros  int64
	reservedAt  time.Time
	refreshedAt time.Time
}

// Engine enforces budgets. Safe for concurrent use; a single engine per
// replica (per-replica enforcement).
type Engine struct {
	store DurableStore
	now   func() time.Time

	mu       sync.Mutex
	counters map[string]*counter // key: scope|window|windowStart

	accepted             atomic.Int64
	degraded             atomic.Int64
	deniedExceeded       atomic.Int64
	deniedUnavailable    atomic.Int64
	deniedRateLimited    atomic.Int64
	persistReserveErrs   atomic.Int64
	persistReconcileErrs atomic.Int64
	persistReleaseErrs   atomic.Int64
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

// AcceptedReservations counts reservations returned by Reserve (including
// those marked Degraded).
func (e *Engine) AcceptedReservations() int64 { return e.accepted.Load() }

// DegradedReservations counts accepted reservations whose synchronous
// durable persist failed (Reservation.Degraded).
func (e *Engine) DegradedReservations() int64 { return e.degraded.Load() }

// DeniedExceeded counts Reserve denials for a scope cap.
func (e *Engine) DeniedExceeded() int64 { return e.deniedExceeded.Load() }

// DeniedUnavailable counts Reserve denials that failed closed because
// durable budget state was unavailable.
func (e *Engine) DeniedUnavailable() int64 { return e.deniedUnavailable.Load() }

// DeniedRateLimited counts §5.4 concurrency-cap rejections.
func (e *Engine) DeniedRateLimited() int64 { return e.deniedRateLimited.Load() }

// RecordRateLimited counts a §5.4 concurrency-cap rejection; the router's
// concurrency guard is the producer of budget.ErrRateLimited.
func (e *Engine) RecordRateLimited() {
	if e != nil {
		e.deniedRateLimited.Add(1)
	}
}

// PersistReserveErrors counts failed durable reservation persists.
func (e *Engine) PersistReserveErrors() int64 { return e.persistReserveErrs.Load() }

// PersistReconcileErrors counts failed durable reconcile persists.
func (e *Engine) PersistReconcileErrors() int64 { return e.persistReconcileErrs.Load() }

// PersistReleaseErrors counts failed durable release persists.
func (e *Engine) PersistReleaseErrors() int64 { return e.persistReleaseErrs.Load() }

// Reservation is an outstanding optimistic hold. Reconcile replaces it
// with actual usage; Release returns it unbilled (only
// provider-billed attempts are charged).
type Reservation struct {
	Scopes   []ScopeCap
	Estimate int64
	EstCost  int64
	// Degraded marks the window where the reservation lives in memory but
	// the synchronous persist has not confirmed. Counted by the engine's
	// degraded metric; problems/logs do not carry budget-degraded yet.
	Degraded     bool
	reservedAt   time.Time            // hold timestamp used for expiry; zero is treated as live
	windowStarts map[string]time.Time // scope|window → effective window start
}

func (r *Reservation) expired(now time.Time) bool {
	return !r.reservedAt.IsZero() && r.reservedAt.Before(now.Add(-ReservationTTL))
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
			// Fail closed for THIS request, then re-stamp from durable
			// truth so the next one has a live window. A store error keeps
			// the counter stale (fail closed until the store recovers).
			state, found, err := e.store.LoadCounter(ctx, sc.Scope, sc.Window, start)
			if err != nil {
				e.deniedUnavailable.Add(1)
				return nil, fmt.Errorf("%w: %s", ErrUnavailable, sc.Scope)
			}
			if found {
				c.committed, c.reserved, c.costMicros, c.reservedAt = state.Committed, state.Reserved, state.CostMicros, state.ReservedAt
			}
			c.refreshedAt = now
			e.deniedUnavailable.Add(1)
			return nil, fmt.Errorf("%w: %s", ErrUnavailable, sc.Scope)
		}
		if !ok {
			state, found, err := e.store.LoadCounter(ctx, sc.Scope, sc.Window, start)
			if err != nil {
				e.deniedUnavailable.Add(1)
				return nil, fmt.Errorf("%w: %s", ErrUnavailable, sc.Scope)
			}
			c = &counter{refreshedAt: now}
			if found {
				c.committed, c.reserved, c.costMicros, c.reservedAt = state.Committed, state.Reserved, state.CostMicros, state.ReservedAt
			}
		}
		if c.committed+c.reserved+estimate > sc.Cap {
			e.deniedExceeded.Add(1)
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
		reservedAt:   now,
		windowStarts: map[string]time.Time{},
	}
	for _, p := range pend {
		ck := counterKey(p.scope, string(p.window), p.start)
		if _, exists := e.counters[ck]; !exists {
			e.counters[ck] = p.c
		}
		p.c.reserved += estimate
		p.c.reservedAt = now
		p.c.refreshedAt = now
		res.windowStarts[p.scope+"|"+string(p.window)] = p.start
		if err := e.store.PersistReservation(ctx, p.scope, p.window, p.start, estimate); err != nil {
			// Persist failures degrade the request (marked),
			// never silently skip the persist.
			res.Degraded = true
			e.persistReserveErrs.Add(1)
		}
	}
	e.accepted.Add(1)
	if res.Degraded {
		e.degraded.Add(1)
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
	expired := res.expired(now)
	reservedDelta := -res.Estimate
	if expired {
		// The sweep (or the TTL bound) already reclaimed this hold; a late
		// settle must still commit actual usage but never release a newer
		// live hold in the same aggregate counter.
		reservedDelta = 0
	}
	for _, sc := range res.Scopes {
		start := res.windowStarts[sc.Scope+"|"+string(sc.Window)]
		k := counterKey(sc.Scope, string(sc.Window), start)
		c, ok := e.counters[k]
		if ok {
			c.committed += actualIn + actualOut
			if !expired {
				c.reserved -= res.Estimate
				if c.reserved < 0 {
					c.reserved = 0
				}
				c.reservedAt = now
			}
			c.costMicros += actualCostMicros
			c.refreshedAt = now
		}
		if err := e.store.PersistReconcile(ctx, sc.Scope, sc.Window, start, actualIn, actualOut, reservedDelta, actualCostMicros); err != nil {
			// Reconcile persistence failure is reported through the
			// store's own error path; the in-memory movement already
			// happened, so the request path is not aborted.
			e.persistReconcileErrs.Add(1)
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
	if res.expired(now) {
		return nil
	}
	var firstErr error
	for _, sc := range res.Scopes {
		start := res.windowStarts[sc.Scope+"|"+string(sc.Window)]
		k := counterKey(sc.Scope, string(sc.Window), start)
		if c, ok := e.counters[k]; ok {
			c.reserved -= res.Estimate
			if c.reserved < 0 {
				c.reserved = 0
			}
			c.reservedAt = now
			c.refreshedAt = now
		}
		if err := e.store.PersistReconcile(ctx, sc.Scope, sc.Window, start, 0, 0, -res.Estimate, 0); err != nil {
			e.persistReleaseErrs.Add(1)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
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

// Sweep reclaims expired holds (crash safety, §5.4 point 3): durable
// rows and in-memory tallies older than ReservationTTL are reclaimed.
// The caller logs the returned store error.
func (e *Engine) Sweep(ctx context.Context) error {
	cutoff := e.now().Add(-ReservationTTL)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, c := range e.counters {
		if c.reserved > 0 && !c.reservedAt.IsZero() && c.reservedAt.Before(cutoff) {
			c.reserved = 0
			c.reservedAt = time.Time{}
		}
	}
	_, err := e.store.SweepReservations(ctx, cutoff)
	return err
}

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
