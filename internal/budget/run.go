// Per-run budget registry (§5.5, OQ-studio-04): studio-api registers
// the clamped caps per sandbox run; the judge lease draws from the
// same run's budget with per-call reservations; teardown closes it.
// A closed budget refuses further reservation — fail-closed, honestly:
// exhaustion ends the run failed: budget-exhausted with partial
// results kept (S4.2 semantics — the engine's Reserve/Reconcile/Release
// mechanics are unchanged).
//
// Replica-local by the same posture as the in-memory ledger: the
// durable counter store swap carries the registry with it.
package budget

import (
	"context"
	"errors"
	"sync"
)

// ErrRunClosed refuses reservation against a closed per-run budget
// (teardown has closed it — no further spend on the run).
var ErrRunClosed = errors.New("budget: run budget closed")

// ErrRunUnknown refuses reservation against an unregistered run: no
// registered budget, no spend (a budget is never absent and never
// unlimited, §5.4).
var ErrRunUnknown = errors.New("budget: unknown run budget")

type runBudget struct {
	scopes []ScopeCap
	cost   int64
	closed bool
}

// RunBudgets is the per-run budget registry. Safe for concurrent use.
type RunBudgets struct {
	mu   sync.Mutex
	runs map[string]*runBudget
}

// NewRunBudgets builds an empty registry.
func NewRunBudgets() *RunBudgets {
	return &RunBudgets{runs: map[string]*runBudget{}}
}

// Register creates or updates the run's cap set while the budget is
// open (a submit retry re-registering the same clamped caps is
// idempotent); a closed budget refuses registration — after teardown
// nothing reopens a run's spend.
func (r *RunBudgets) Register(runID string, scopes []ScopeCap) error {
	if runID == "" {
		return errors.New("budget: run id is required")
	}
	if len(scopes) == 0 {
		return errors.New("budget: a run budget is never absent (no scopes)")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rb, ok := r.runs[runID]
	if ok {
		if rb.closed {
			return ErrRunClosed
		}
		rb.scopes = append([]ScopeCap(nil), scopes...)
		return nil
	}
	r.runs[runID] = &runBudget{scopes: append([]ScopeCap(nil), scopes...)}
	return nil
}

// RegisterRun registers the §5.5 per-run cap set — the applied token cap
// as the run-scoped WindowRun scope, the cost ceiling alongside — in one
// atomic step, with Register's idempotency and closed-run refusal (a
// submit retry re-registering the same clamped caps is idempotent; after
// teardown nothing reopens a run's spend). The cost cap is recorded with
// the run, not as a token scope: ScopeCap.Cap counts tokens, so a cost
// ceiling would be silently mis-enforced there.
func (r *RunBudgets) RegisterRun(runID string, tokenCap, costCapMicros int64) error {
	if runID == "" {
		return errors.New("budget: run id is required")
	}
	if tokenCap <= 0 {
		return errors.New("budget: a run budget is never absent (no scopes)")
	}
	scopes := []ScopeCap{{Scope: ScopeRun + "/" + runID, Window: WindowRun, Cap: tokenCap}}
	r.mu.Lock()
	defer r.mu.Unlock()
	rb, ok := r.runs[runID]
	if ok {
		if rb.closed {
			return ErrRunClosed
		}
		rb.scopes = append([]ScopeCap(nil), scopes...)
		rb.cost = costCapMicros
		return nil
	}
	r.runs[runID] = &runBudget{scopes: scopes, cost: costCapMicros}
	return nil
}

// CostCapMicros resolves the run's recorded §5.5 cost ceiling. The
// second return is false for unknown runs; a closed run still reports
// its recorded caps (close flips the refusal, not the record).
func (r *RunBudgets) CostCapMicros(runID string) (int64, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rb, ok := r.runs[runID]
	if !ok {
		return 0, false
	}
	return rb.cost, true
}

// Close marks the run's budget closed — idempotent, and a no-op for an
// unknown run (closing is closing). Reports whether the registry knew
// the run, for callers that log the distinction.
func (r *RunBudgets) Close(runID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rb, ok := r.runs[runID]
	if !ok {
		return false
	}
	rb.closed = true
	return true
}

// Closed reports the registry's mark. An unknown run reports false —
// the honest refusal for those rides Scopes' ErrRunUnknown.
func (r *RunBudgets) Closed(runID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	rb, ok := r.runs[runID]
	return ok && rb.closed
}

// Scopes resolves the run's enforced cap set. Closed or unknown runs
// refuse (fail closed) — the caller denies the spend before any dial.
func (r *RunBudgets) Scopes(runID string) ([]ScopeCap, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rb, ok := r.runs[runID]
	if !ok {
		return nil, ErrRunUnknown
	}
	if rb.closed {
		return nil, ErrRunClosed
	}
	return append([]ScopeCap(nil), rb.scopes...), nil
}

// Reserve takes a per-call reservation against a registered run
// budget (§5.5: the judge lease draws from the same per-run budget):
// the registry gate (closed/unknown refuse) then the engine's
// optimistic ledger with the run's own scopes. Exhaustion surfaces the
// engine's Denial — the run fails budget-exhausted with partial
// results kept.
func (r *RunBudgets) Reserve(ctx context.Context, e *Engine, runID string, estimate int64) (*Reservation, error) {
	scopes, err := r.Scopes(runID)
	if err != nil {
		return nil, err
	}
	return e.Reserve(ctx, scopes, estimate)
}
