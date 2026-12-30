//go:build livepg

package outbox

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/budget"
)

func TestLiveBudgetCounterSQL(t *testing.T) {
	st := liveStore(t)
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	scope := fmt.Sprintf("livepg-budget/%d", time.Now().UnixNano())
	start := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.budget_counters where scope = $1`, scope)
	})

	if err := st.PersistReservation(ctx, scope, budget.WindowRun, start, 100); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	if err := st.PersistReservation(ctx, scope, budget.WindowRun, start, 50); err != nil {
		t.Fatalf("reserve2: %v", err)
	}
	got, ok, err := st.LoadCounter(ctx, scope, budget.WindowRun, start)
	if err != nil || !ok {
		t.Fatalf("load: ok=%v err=%v", ok, err)
	}
	if got.Reserved != 150 || got.Committed != 0 || got.CostMicros != 0 || got.ReservedAt.IsZero() {
		t.Errorf("after reserves = %+v, want reserved 150", got)
	}

	old := time.Now().UTC().Add(-time.Hour)
	if _, err := st.Pool.Exec(ctx, `
		update gateway.budget_counters set reserved_at = $2
		where scope = $1 and "window" = $3 and window_start = $4`,
		scope, old, string(budget.WindowRun), start); err != nil {
		t.Fatalf("age reserved_at: %v", err)
	}
	if err := st.PersistReconcile(ctx, scope, budget.WindowRun, start, 30, 20, -60, 7_000); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	got, _, err = st.LoadCounter(ctx, scope, budget.WindowRun, start)
	if err != nil {
		t.Fatalf("load after reconcile: %v", err)
	}
	if got.Committed != 50 || got.Reserved != 90 || got.CostMicros != 7_000 {
		t.Errorf("after reconcile = %+v, want committed 50 reserved 90 cost 7000", got)
	}
	if !got.ReservedAt.After(old.Add(time.Minute)) {
		t.Errorf("reconcile did not refresh reserved_at: %v (old %v)", got.ReservedAt, old)
	}

	freshScope := scope + "/fresh"
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.budget_counters where scope = $1`, freshScope)
	})
	if err := st.PersistReconcile(ctx, freshScope, budget.WindowRun, start, 7, 3, -5, 11); err != nil {
		t.Fatalf("insert reconcile: %v", err)
	}
	got, ok, err = st.LoadCounter(ctx, freshScope, budget.WindowRun, start)
	if err != nil || !ok {
		t.Fatalf("load inserted reconcile: ok=%v err=%v", ok, err)
	}
	if got.Committed != 10 || got.Reserved != 0 || got.CostMicros != 11 {
		t.Errorf("insert reconcile = %+v, want committed 10 reserved 0 cost 11", got)
	}
	if err := st.PersistReservation(ctx, freshScope, budget.WindowRun, start, 40); err != nil {
		t.Fatalf("reserve fresh: %v", err)
	}

	if _, err := st.Pool.Exec(ctx, `
		update gateway.budget_counters set reserved_at = $2
		where scope = $1 and "window" = $3 and window_start = $4`,
		scope, time.Now().UTC().Add(-2*time.Hour), string(budget.WindowRun), start); err != nil {
		t.Fatalf("age for sweep: %v", err)
	}
	if _, err := st.SweepReservations(ctx, time.Now().UTC().Add(-budget.ReservationTTL)); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	got, _, err = st.LoadCounter(ctx, scope, budget.WindowRun, start)
	if err != nil {
		t.Fatalf("load after sweep: %v", err)
	}
	if got.Reserved != 0 || got.Committed != 50 || got.CostMicros != 7_000 {
		t.Errorf("after sweep = %+v, want reserved 0 with committed/cost intact", got)
	}
	got, _, err = st.LoadCounter(ctx, freshScope, budget.WindowRun, start)
	if err != nil {
		t.Fatalf("load fresh after sweep: %v", err)
	}
	if got.Reserved != 40 {
		t.Errorf("fresh reserved after sweep = %d, want 40 preserved", got.Reserved)
	}
}
