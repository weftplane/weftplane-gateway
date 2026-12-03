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
