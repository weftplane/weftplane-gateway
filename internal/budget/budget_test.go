package budget

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

type recordingStore struct {
	NoopStore
	reservations []string // "scope|window|delta"
	degradeNext  error
}

func (r *recordingStore) PersistReservation(_ context.Context, scope string, w Window, _ time.Time, delta int64) error {
	if r.degradeNext != nil {
		return r.degradeNext
	}
	r.reservations = append(r.reservations, scope+"|"+string(w)+"|"+string(rune(delta)))
	return nil
}

func scopes() []ScopeCap {
	return []ScopeCap{
		{Scope: "release/prod/ai-agents/sre", Window: WindowRun, Cap: 200_000},
		{Scope: "release/prod/ai-agents/sre", Window: WindowDay, Cap: 5_000_000},
		{Scope: "workspace/acme", Window: WindowDay, Cap: 10_000_000},
	}
}

func TestReserveReconcileCycle(t *testing.T) {
	e := NewEngine(nil)
	res, err := e.Reserve(context.Background(), scopes(), 10_000)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if res.Degraded {
		t.Error("no-op store must not degrade")
	}
	// Committed+reserved reflect the hold pre-dial.
	c, r := e.Snapshot("workspace/acme", WindowDay, time.Now())
	if c != 0 || r != 10_000 {
		t.Errorf("post-reserve snapshot = (%d,%d), want (0,10000)", c, r)
	}
	if err := e.Reconcile(context.Background(), res, 3_000, 2_000, 500); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	c, r = e.Snapshot("workspace/acme", WindowDay, time.Now())
	if c != 5_000 || r != 0 {
		t.Errorf("post-reconcile snapshot = (%d,%d), want (5000,0)", c, r)
	}
}

func TestDenyAtExactlyCap(t *testing.T) {
	e := NewEngine(nil)
	// Fill the run cap to exactly 200k committed.
	res, err := e.Reserve(context.Background(), scopes(), 200_000)
	if err != nil {
		t.Fatalf("reserve to cap: %v", err)
	}
	if err := e.Reconcile(context.Background(), res, 200_000, 0, 0); err != nil {
		t.Fatal(err)
	}
	// The next token would exceed: deny pre-dial with full details.
	_, err = e.Reserve(context.Background(), scopes(), 1)
	var denial Denial
	if !errors.As(err, &denial) {
		t.Fatalf("want Denial, got %v", err)
	}
	if denial.Scope != "release/prod/ai-agents/sre" || denial.Window != WindowRun || denial.Limit != 200_000 || denial.Committed != 200_000 {
		t.Errorf("denial details wrong: %+v", denial)
	}
	if !denial.ResetAt.IsZero() {
		t.Errorf("run-window denial must not carry a resetAt: %v", denial.ResetAt)
	}
}

func TestNoPartialHoldsOnDenial(t *testing.T) {
	e := NewEngine(nil)
	// Workspace cap 10M, run cap 200k: an estimate over the run cap must
	// not leave residue on any scope (checked before mutated, §6.2).
	_, err := e.Reserve(context.Background(), scopes(), 300_000)
	if !errors.As(err, new(Denial)) {
		t.Fatalf("want denial, got %v", err)
	}
	c, r := e.Snapshot("workspace/acme", WindowDay, time.Now())
	if c != 0 || r != 0 {
		t.Errorf("partial hold leaked to workspace: (%d,%d)", c, r)
	}
}

func TestDayWindowResetAtAndRoll(t *testing.T) {
	e := NewEngine(nil)
	now := time.Date(2026, 11, 21, 15, 30, 0, 0, time.UTC)
	e.SetClock(func() time.Time { return now })
	one := []ScopeCap{{Scope: "release/r", Window: WindowDay, Cap: 100}}
	if _, err := e.Reserve(context.Background(), one, 100); err != nil {
		t.Fatal(err)
	}
	_, err := e.Reserve(context.Background(), one, 1)
	var denial Denial
	if !errors.As(err, &denial) {
		t.Fatalf("want denial: %v", err)
	}
	want := time.Date(2026, 11, 22, 0, 0, 0, 0, time.UTC)
	if !denial.ResetAt.Equal(want) {
		t.Errorf("resetAt = %v, want %v", denial.ResetAt, want)
	}
	// Roll the UTC day: a fresh window, fresh budget.
	e.SetClock(func() time.Time { return now.Add(13 * time.Hour) })
	if _, err := e.Reserve(context.Background(), one, 100); err != nil {
		t.Errorf("post-roll reserve: %v", err)
	}
}

func TestStaleCounterFailsClosed(t *testing.T) {
	e := NewEngine(nil)
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	if _, err := e.Reserve(context.Background(), one, 50); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	// Age the counter beyond the staleness bound.
	e.SetClock(func() time.Time { return t0.Add(MaxStaleness + time.Second) })
	_, err := e.Reserve(context.Background(), one, 10)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "release/r") {
		t.Errorf("stale counter must fail closed naming the scope, got %v", err)
	}
	// Staleness is recoverable: the deny refreshed the view, so the next
	// request has a live window — and the pre-idle hold still counts
	// (no fail-open via tally loss).
	_, err = e.Reserve(context.Background(), one, 10)
	if err != nil {
		t.Fatalf("post-deny reserve must recover, got %v", err)
	}
	if _, r := e.Snapshot("release/r", WindowRun, time.Now()); r != 60 {
		t.Errorf("reserved = %d, want 60 (the pre-idle 50 hold must survive the refresh)", r)
	}
	_, err = e.Reserve(context.Background(), one, 50)
	var denial Denial
	if !errors.As(err, &denial) {
		t.Fatalf("reserve past cap after recovery: want Denial, got %v", err)
	}
}

func TestDegradedReservationOnPersistFailure(t *testing.T) {
	store := &recordingStore{degradeNext: errors.New("pg down")}
	e := NewEngine(store)
	res, err := e.Reserve(context.Background(), scopes(), 100)
	if err != nil {
		t.Fatalf("persist failure must degrade, not deny: %v", err)
	}
	if !res.Degraded {
		t.Error("S-gw-3.6: failed sync persist must mark budget-degraded")
	}
}

func TestReleaseUnbilled(t *testing.T) {
	e := NewEngine(nil)
	res, _ := e.Reserve(context.Background(), scopes(), 1_000)
	if err := e.Release(context.Background(), res); err != nil {
		t.Fatal(err)
	}
	_, r := e.Snapshot("workspace/acme", WindowDay, time.Now())
	if r != 0 {
		t.Errorf("release left reserved=%d", r)
	}
}

func TestCostAccumulatesAndWindowed(t *testing.T) {
	e := NewEngine(nil)
	res, _ := e.Reserve(context.Background(), scopes(), 100)
	_ = e.Reconcile(context.Background(), res, 10, 10, 7_000_000)
	res2, _ := e.Reserve(context.Background(), scopes(), 100)
	_ = e.Reconcile(context.Background(), res2, 10, 10, 6_000_000)
	// Cost is carried on the counter (enforcement of the cost cap rides
	// the workspace/month scope's own cap check — the engine
	// accumulates; the token path is the enforced surface).
	c, _ := e.Snapshot("workspace/acme", WindowDay, time.Now())
	if c != 40 {
		t.Errorf("committed = %d, want 40", c)
	}
}

type reconcileCall struct {
	scope                   string
	w                       Window
	in, out, reserved, cost int64
}

type fakeDurableStore struct {
	NoopStore
	rows                map[string]*CounterState
	reconciles          []reconcileCall
	loadErr             error
	persistReserveErr   error
	persistReconcileErr error
	swept               time.Time
	sweepN              int64
	now                 func() time.Time
}

func newFakeDurableStore() *fakeDurableStore {
	return &fakeDurableStore{rows: map[string]*CounterState{}, now: time.Now}
}

func durableKey(scope string, w Window, start time.Time) string {
	return scope + "|" + string(w) + "|" + start.UTC().Format(time.RFC3339)
}

func (s *fakeDurableStore) PersistReservation(_ context.Context, scope string, w Window, start time.Time, delta int64) error {
	if s.persistReserveErr != nil {
		return s.persistReserveErr
	}
	k := durableKey(scope, w, start)
	c, ok := s.rows[k]
	if !ok {
		c = &CounterState{}
		s.rows[k] = c
	}
	c.Reserved += delta
	if c.Reserved < 0 {
		c.Reserved = 0
	}
	c.ReservedAt = s.now()
	return nil
}

func (s *fakeDurableStore) PersistReconcile(_ context.Context, scope string, w Window, start time.Time, inDelta, outDelta, reservedDelta, costDelta int64) error {
	if s.persistReconcileErr != nil {
		return s.persistReconcileErr
	}
	s.reconciles = append(s.reconciles, reconcileCall{scope, w, inDelta, outDelta, reservedDelta, costDelta})
	k := durableKey(scope, w, start)
	c, ok := s.rows[k]
	if !ok {
		c = &CounterState{}
		s.rows[k] = c
	}
	c.Committed += inDelta + outDelta
	c.Reserved += reservedDelta
	if c.Reserved < 0 {
		c.Reserved = 0
	}
	c.CostMicros += costDelta
	c.ReservedAt = s.now()
	return nil
}

func (s *fakeDurableStore) LoadCounter(_ context.Context, scope string, w Window, start time.Time) (CounterState, bool, error) {
	if s.loadErr != nil {
		return CounterState{}, false, s.loadErr
	}
	c, ok := s.rows[durableKey(scope, w, start)]
	if !ok {
		return CounterState{}, false, nil
	}
	return *c, true, nil
}

func (s *fakeDurableStore) SweepReservations(_ context.Context, olderThan time.Time) (int64, error) {
	s.swept = olderThan
	var n int64
	for _, c := range s.rows {
		if c.Reserved > 0 && c.ReservedAt.Before(olderThan) {
			c.Reserved = 0
			n++
		}
	}
	s.sweepN += n
	return n, nil
}

func TestDurableCounterLoadsAcrossEngineRestart(t *testing.T) {
	store := newFakeDurableStore()
	now := time.Now()
	e := NewEngine(store)
	e.SetClock(func() time.Time { return now })
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	res, err := e.Reserve(context.Background(), one, 40)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Reconcile(context.Background(), res, 10, 5, 7); err != nil {
		t.Fatal(err)
	}
	call := store.reconciles[len(store.reconciles)-1]
	if call.in != 10 || call.out != 5 || call.reserved != -40 || call.cost != 7 {
		t.Errorf("reconcile deltas = %+v", call)
	}

	fresh := NewEngine(store)
	fresh.SetClock(func() time.Time { return now })
	res2, err := fresh.Reserve(context.Background(), one, 50) // 15 committed + 50 fits
	if err != nil {
		t.Fatalf("fresh engine reserve: %v", err)
	}
	if c, r := fresh.Snapshot("release/r", WindowRun, now); c != 15 || r != 50 {
		t.Errorf("reloaded snapshot = (%d,%d), want (15,50)", c, r)
	}
	if _, err := fresh.Reserve(context.Background(), one, 40); !errors.As(err, new(Denial)) {
		t.Errorf("reloaded committed must enforce cap, got %v", err)
	}
	_ = res2
}

func TestStaleCounterReloadsDurableTruth(t *testing.T) {
	store := newFakeDurableStore()
	t0 := time.Now()
	e := NewEngine(store)
	e.SetClock(func() time.Time { return t0 })
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	if _, err := e.Reserve(context.Background(), one, 10); err != nil {
		t.Fatal(err)
	}
	// Durable truth advances elsewhere while the local view goes stale.
	store.rows[durableKey("release/r", WindowRun, time.Time{})].Committed = 90
	store.rows[durableKey("release/r", WindowRun, time.Time{})].Reserved = 0
	e.SetClock(func() time.Time { return t0.Add(MaxStaleness + time.Second) })
	if _, err := e.Reserve(context.Background(), one, 5); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stale reserve = %v, want ErrUnavailable", err)
	}
	if _, err := e.Reserve(context.Background(), one, 5); err != nil {
		t.Fatalf("post-refresh reserve: %v", err)
	}
	_, err := e.Reserve(context.Background(), one, 10)
	denial, ok := err.(Denial)
	if !ok || denial.Committed != 90 {
		t.Fatalf("want denial at durable committed=90, got %v", err)
	}
}

func TestStaleLoadFailureStaysFailClosed(t *testing.T) {
	store := newFakeDurableStore()
	t0 := time.Now()
	e := NewEngine(store)
	e.SetClock(func() time.Time { return t0 })
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	if _, err := e.Reserve(context.Background(), one, 10); err != nil {
		t.Fatal(err)
	}
	store.loadErr = errors.New("pg down")
	e.SetClock(func() time.Time { return t0.Add(MaxStaleness + time.Second) })
	for i := 0; i < 2; i++ {
		if _, err := e.Reserve(context.Background(), one, 1); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("stale+load-error reserve %d = %v, want ErrUnavailable", i, err)
		}
	}
	store.loadErr = nil
	if _, err := e.Reserve(context.Background(), one, 1); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first recovery reserve = %v, want ErrUnavailable", err)
	}
	if _, err := e.Reserve(context.Background(), one, 1); err != nil {
		t.Fatalf("recovered reserve: %v", err)
	}
}

func TestReleasePersistsDurableDecrement(t *testing.T) {
	store := newFakeDurableStore()
	e := NewEngine(store)
	res, err := e.Reserve(context.Background(), scopes(), 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Release(context.Background(), res); err != nil {
		t.Fatal(err)
	}
	for k, c := range store.rows {
		if c.Reserved != 0 {
			t.Errorf("%s durable reserved = %d, want 0", k, c.Reserved)
		}
	}
	if len(store.rows) != len(scopes()) {
		t.Errorf("durable rows = %d, want %d", len(store.rows), len(scopes()))
	}
}

func TestSweepReclaimsExpiredDurableAndMemoryHolds(t *testing.T) {
	store := newFakeDurableStore()
	t0 := time.Now()
	store.now = func() time.Time { return t0 }
	e := NewEngine(store)
	e.SetClock(func() time.Time { return t0 })
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	if _, err := e.Reserve(context.Background(), one, 60); err != nil {
		t.Fatal(err)
	}
	e.SetClock(func() time.Time { return t0.Add(ReservationTTL + time.Second) })
	if err := e.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, r := e.Snapshot("release/r", WindowRun, time.Now()); r != 0 {
		t.Errorf("memory reserved after sweep = %d, want 0", r)
	}
	if store.sweepN != 1 {
		t.Errorf("durable sweep reclaimed %d rows, want 1", store.sweepN)
	}
	if _, err := e.Reserve(context.Background(), one, 60); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first reserve after sweep = %v, want stale fail-closed", err)
	}
	if _, err := e.Reserve(context.Background(), one, 60); err != nil {
		t.Fatalf("reserve after sweep refresh: %v", err)
	}
}

func TestLoadFailureOnColdCounterFailsClosed(t *testing.T) {
	store := newFakeDurableStore()
	store.loadErr = errors.New("pg down")
	e := NewEngine(store)
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	if _, err := e.Reserve(context.Background(), one, 10); !errors.Is(err, ErrUnavailable) {
		t.Errorf("cold load failure = %v, want ErrUnavailable", err)
	}
}

func TestLateReconcileAfterSweepPreservesNewHold(t *testing.T) {
	store := newFakeDurableStore()
	now := time.Now()
	store.now = func() time.Time { return now }
	e := NewEngine(store)
	e.SetClock(func() time.Time { return now })
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	old, err := e.Reserve(context.Background(), one, 60)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(ReservationTTL + time.Second)
	if err := e.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve(context.Background(), one, 20); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first reserve after sweep = %v, want stale fail-closed", err)
	}
	if _, err := e.Reserve(context.Background(), one, 40); err != nil {
		t.Fatalf("reserve new hold: %v", err)
	}
	if err := e.Reconcile(context.Background(), old, 10, 0, 0); err != nil {
		t.Fatal(err)
	}
	if c, r := e.Snapshot("release/r", WindowRun, now); c != 10 || r != 40 {
		t.Errorf("snapshot after late reconcile = (%d,%d), want (10,40)", c, r)
	}
	row := store.rows[durableKey("release/r", WindowRun, time.Time{})]
	if row.Committed != 10 || row.Reserved != 40 {
		t.Errorf("durable after late reconcile = committed %d reserved %d, want 10/40", row.Committed, row.Reserved)
	}
	if last := store.reconciles[len(store.reconciles)-1]; last.reserved != 0 {
		t.Errorf("late reconcile reserved delta = %d, want 0", last.reserved)
	}
}

func TestLateReleaseAfterSweepPreservesNewHold(t *testing.T) {
	store := newFakeDurableStore()
	now := time.Now()
	store.now = func() time.Time { return now }
	e := NewEngine(store)
	e.SetClock(func() time.Time { return now })
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	old, err := e.Reserve(context.Background(), one, 60)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(ReservationTTL + time.Second)
	if err := e.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve(context.Background(), one, 20); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("first reserve after sweep = %v, want stale fail-closed", err)
	}
	if _, err := e.Reserve(context.Background(), one, 40); err != nil {
		t.Fatalf("reserve new hold: %v", err)
	}
	if err := e.Release(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if _, r := e.Snapshot("release/r", WindowRun, now); r != 40 {
		t.Errorf("memory reserved after late release = %d, want 40", r)
	}
	if row := store.rows[durableKey("release/r", WindowRun, time.Time{})]; row.Reserved != 40 {
		t.Errorf("durable reserved after late release = %d, want 40", row.Reserved)
	}
}

func TestEngineCountersAcceptedAndDegraded(t *testing.T) {
	ctx := context.Background()
	ok := NewEngine(nil)
	if _, err := ok.Reserve(ctx, scopes(), 100); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if got := ok.AcceptedReservations(); got != 1 {
		t.Errorf("accepted = %d, want 1", got)
	}
	if got := ok.DegradedReservations(); got != 0 {
		t.Errorf("degraded = %d, want 0", got)
	}
	if got := ok.PersistReserveErrors(); got != 0 {
		t.Errorf("persist reserve errors = %d, want 0", got)
	}

	store := &recordingStore{degradeNext: errors.New("pg down")}
	deg := NewEngine(store)
	res, err := deg.Reserve(ctx, scopes(), 100)
	if err != nil {
		t.Fatalf("degraded reserve: %v", err)
	}
	if !res.Degraded {
		t.Fatal("persist failure must mark degraded")
	}
	if got := deg.AcceptedReservations(); got != 1 {
		t.Errorf("accepted = %d, want 1", got)
	}
	if got := deg.DegradedReservations(); got != 1 {
		t.Errorf("degraded = %d, want 1", got)
	}
	if got := deg.PersistReserveErrors(); got != int64(len(scopes())) {
		t.Errorf("persist reserve errors = %d, want %d", got, len(scopes()))
	}

	store.degradeNext = nil
	if _, err := deg.Reserve(ctx, scopes(), 100); err != nil {
		t.Fatalf("second reserve: %v", err)
	}
	if got := deg.AcceptedReservations(); got != 2 {
		t.Errorf("accepted = %d, want 2", got)
	}
	if got := deg.DegradedReservations(); got != 1 {
		t.Errorf("degraded = %d, want 1", got)
	}
}

func TestEngineCountersDeniedExceeded(t *testing.T) {
	e := NewEngine(nil)
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 10}}
	if _, err := e.Reserve(context.Background(), one, 10); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Reserve(context.Background(), one, 1); !errors.As(err, new(Denial)) {
		t.Fatalf("want denial, got %v", err)
	}
	if got := e.DeniedExceeded(); got != 1 {
		t.Errorf("denied exceeded = %d, want 1", got)
	}
	if got := e.DeniedUnavailable(); got != 0 {
		t.Errorf("denied unavailable = %d, want 0", got)
	}
	if got := e.AcceptedReservations(); got != 1 {
		t.Errorf("accepted = %d, want 1", got)
	}
}

func TestEngineCountersDeniedUnavailable(t *testing.T) {
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}

	store := newFakeDurableStore()
	store.loadErr = errors.New("pg down")
	e := NewEngine(store)
	if _, err := e.Reserve(context.Background(), one, 10); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cold load failure = %v, want ErrUnavailable", err)
	}
	if got := e.DeniedUnavailable(); got != 1 {
		t.Errorf("denied unavailable = %d, want 1", got)
	}
	if got := e.AcceptedReservations(); got != 0 {
		t.Errorf("accepted = %d, want 0", got)
	}

	store2 := newFakeDurableStore()
	t0 := time.Now()
	e2 := NewEngine(store2)
	e2.SetClock(func() time.Time { return t0 })
	if _, err := e2.Reserve(context.Background(), one, 10); err != nil {
		t.Fatal(err)
	}
	e2.SetClock(func() time.Time { return t0.Add(MaxStaleness + time.Second) })
	if _, err := e2.Reserve(context.Background(), one, 10); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("stale reserve = %v, want ErrUnavailable", err)
	}
	if got := e2.DeniedUnavailable(); got != 1 {
		t.Errorf("stale denied unavailable = %d, want 1", got)
	}
	if got := e2.AcceptedReservations(); got != 1 {
		t.Errorf("accepted = %d, want 1", got)
	}
}

func TestEngineCountsRateLimited(t *testing.T) {
	e := NewEngine(nil)
	e.RecordRateLimited()
	if got := e.DeniedRateLimited(); got != 1 {
		t.Errorf("denied rate limited = %d, want 1", got)
	}
	var nilEngine *Engine
	nilEngine.RecordRateLimited()
}

func TestEngineCountsReconcileAndReleasePersistErrors(t *testing.T) {
	store := newFakeDurableStore()
	e := NewEngine(store)
	one := []ScopeCap{{Scope: "release/r", Window: WindowRun, Cap: 100}}
	res, err := e.Reserve(context.Background(), one, 10)
	if err != nil {
		t.Fatal(err)
	}
	store.persistReconcileErr = errors.New("pg down")
	if err := e.Reconcile(context.Background(), res, 5, 5, 0); err != nil {
		t.Fatalf("reconcile must not abort on persist error: %v", err)
	}
	if got := e.PersistReconcileErrors(); got != 1 {
		t.Errorf("persist reconcile errors = %d, want 1", got)
	}

	res2, err := e.Reserve(context.Background(), one, 10)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Release(context.Background(), res2); err == nil {
		t.Fatal("release must surface the persist error to the caller")
	}
	if got := e.PersistReleaseErrors(); got != 1 {
		t.Errorf("persist release errors = %d, want 1", got)
	}
	if got := e.PersistReconcileErrors(); got != 1 {
		t.Errorf("persist reconcile errors = %d, want 1", got)
	}
}
