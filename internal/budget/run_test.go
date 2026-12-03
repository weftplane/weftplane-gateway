package budget

// Per-run budget registry tests (§5.5, OQ-studio-04): registration,
// idempotent close, fail-closed reservation refusal.

import (
	"context"
	"errors"
	"testing"
	"time"
)

func runScopes() []ScopeCap {
	return []ScopeCap{{Scope: "run/8f3ac2", Window: WindowRun, Cap: 1000}}
}

func TestRunBudgetsRegisterAndReserve(t *testing.T) {
	runs := NewRunBudgets()
	if err := runs.Register("8f3ac2", runScopes()); err != nil {
		t.Fatalf("register: %v", err)
	}
	e := NewEngine(NoopStore{})
	res, err := runs.Reserve(context.Background(), e, "8f3ac2", 400)
	if err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if err := e.Reconcile(context.Background(), res, 150, 50, 0); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	committed, reserved := e.Snapshot("run/8f3ac2", WindowRun, time.Now())
	if committed != 200 || reserved != 0 {
		t.Fatalf("post-reconcile committed/reserved = %d/%d", committed, reserved)
	}
}

func TestRunBudgetsCloseRefusesReservation(t *testing.T) {
	runs := NewRunBudgets()
	e := NewEngine(NoopStore{})
	if err := runs.Register("8f3ac2", runScopes()); err != nil {
		t.Fatalf("register: %v", err)
	}
	// Idempotent close: a repeat close still finds the entry and holds.
	if !runs.Close("8f3ac2") {
		t.Fatal("close of a known run reported unknown")
	}
	if !runs.Closed("8f3ac2") {
		t.Fatal("run not marked closed")
	}
	if !runs.Close("8f3ac2") {
		t.Fatal("second close lost the registry entry")
	}
	if _, err := runs.Reserve(context.Background(), e, "8f3ac2", 10); !errors.Is(err, ErrRunClosed) {
		t.Fatalf("reserve after close = %v, want ErrRunClosed", err)
	}
	if _, err := runs.Scopes("8f3ac2"); !errors.Is(err, ErrRunClosed) {
		t.Fatalf("scopes after close = %v, want ErrRunClosed", err)
	}
	if err := runs.Register("8f3ac2", runScopes()); !errors.Is(err, ErrRunClosed) {
		t.Fatalf("re-register after close = %v, want ErrRunClosed", err)
	}
}

func TestRunBudgetsUnknownRunFailsClosed(t *testing.T) {
	runs := NewRunBudgets()
	if runs.Close("nope") {
		t.Fatal("close of an unknown run reported known")
	}
	if runs.Closed("nope") {
		t.Fatal("unknown run reported closed")
	}
	if _, err := runs.Scopes("nope"); !errors.Is(err, ErrRunUnknown) {
		t.Fatalf("scopes of unknown run = %v, want ErrRunUnknown", err)
	}
	e := NewEngine(NoopStore{})
	if _, err := runs.Reserve(context.Background(), e, "nope", 10); !errors.Is(err, ErrRunUnknown) {
		t.Fatalf("reserve of unknown run = %v, want ErrRunUnknown", err)
	}
}

func TestRunBudgetsRegisterValidation(t *testing.T) {
	runs := NewRunBudgets()
	if err := runs.Register("", runScopes()); err == nil {
		t.Fatal("empty run id accepted")
	}
	if err := runs.Register("8f3ac2", nil); err == nil {
		t.Fatal("empty scope set accepted (a budget is never absent)")
	}
}

func TestRunBudgetsExhaustionDeniesPerCall(t *testing.T) {
	// S4.2 semantics mirrored: per-call reservation against the run's
	// own scopes; over-cap denial carries the engine's Denial (the run
	// fails budget-exhausted with partial results kept).
	runs := NewRunBudgets()
	e := NewEngine(NoopStore{})
	if err := runs.Register("8f3ac2", []ScopeCap{{Scope: "run/8f3ac2", Window: WindowRun, Cap: 100}}); err != nil {
		t.Fatalf("register: %v", err)
	}
	_, err := runs.Reserve(context.Background(), e, "8f3ac2", 150)
	var denial Denial
	if !errors.As(err, &denial) {
		t.Fatalf("over-cap reserve = %v, want a Denial", err)
	}
	if denial.Scope != "run/8f3ac2" {
		t.Fatalf("denial scope = %q", denial.Scope)
	}
}

// TestRunBudgetsRegisterRun pins the §5.5 register-surface entry: the
// applied token cap becomes the run-scoped WindowRun scope, the cost
// ceiling rides alongside (never as a token scope), and a submit retry
// re-registering is idempotent while a closed run refuses.
func TestRunBudgetsRegisterRun(t *testing.T) {
	runs := NewRunBudgets()
	if err := runs.RegisterRun("8f3ac2", 1000, 5000); err != nil {
		t.Fatalf("register: %v", err)
	}
	scopes, err := runs.Scopes("8f3ac2")
	if err != nil || len(scopes) != 1 || scopes[0].Scope != "run/8f3ac2" || scopes[0].Window != WindowRun || scopes[0].Cap != 1000 {
		t.Fatalf("scopes = %+v (err %v), want the run-scoped token cap", scopes, err)
	}
	if cost, ok := runs.CostCapMicros("8f3ac2"); !ok || cost != 5000 {
		t.Fatalf("cost cap = %d/%v, want 5000/true", cost, ok)
	}

	// A submit retry re-registering the applied caps is idempotent.
	if err := runs.RegisterRun("8f3ac2", 1000, 5000); err != nil {
		t.Fatalf("re-register: %v", err)
	}
	if cost, ok := runs.CostCapMicros("8f3ac2"); !ok || cost != 5000 {
		t.Fatalf("cost cap after replay = %d/%v", cost, ok)
	}

	// The judge path reserves against the registered run's own scope.
	e := NewEngine(NoopStore{})
	if _, err := runs.Reserve(context.Background(), e, "8f3ac2", 400); err != nil {
		t.Fatalf("reserve: %v", err)
	}

	// A closed run refuses registration — after teardown nothing
	// reopens a run's spend.
	runs.Close("8f3ac2")
	if err := runs.RegisterRun("8f3ac2", 1000, 5000); !errors.Is(err, ErrRunClosed) {
		t.Fatalf("re-register after close = %v, want ErrRunClosed", err)
	}

	// A run budget is never absent and never unlimited; unknown runs
	// report no cost cap.
	if err := runs.RegisterRun("nope", 0, 5000); err == nil {
		t.Fatal("zero token cap accepted")
	}
	if err := runs.RegisterRun("", 1000, 5000); err == nil {
		t.Fatal("empty run id accepted")
	}
	if _, ok := runs.CostCapMicros("nope"); ok {
		t.Fatal("unknown run reported a cost cap")
	}
}
