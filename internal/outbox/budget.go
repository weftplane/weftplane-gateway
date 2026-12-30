package outbox

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/weftplane/weftplane-gateway/internal/budget"
)

// Compile-time assertion: the gateway schema store is the durable budget seam.
var _ budget.DurableStore = (*Store)(nil)

const budgetWriteTimeout = 2 * time.Second

// PersistReservation adds an optimistic hold to the durable counter
// synchronously (§5.4 point 1).
func (s *Store) PersistReservation(ctx context.Context, scope string, w budget.Window, start time.Time, delta int64) error {
	ctx, cancel := context.WithTimeout(ctx, budgetWriteTimeout)
	defer cancel()
	if _, err := s.Pool.Exec(ctx, `
		insert into gateway.budget_counters (scope, "window", window_start, reservations, reserved_at, updated_at)
		values ($1, $2, $3, greatest(0, $4::bigint), now(), now())
		on conflict (scope, "window", window_start) do update
		set reservations = gateway.budget_counters.reservations + excluded.reservations,
		    reserved_at = now(),
		    updated_at = now()`,
		scope, string(w), start.UTC(), delta,
	); err != nil {
		return fmt.Errorf("outbox: budget reserve: %w", err)
	}
	return nil
}

// PersistReconcile applies actual usage and releases the hold (reconcile
// and unbilled release both ride this movement).
func (s *Store) PersistReconcile(ctx context.Context, scope string, w budget.Window, start time.Time, inDelta, outDelta, reservedDelta, costDelta int64) error {
	ctx, cancel := context.WithTimeout(ctx, budgetWriteTimeout)
	defer cancel()
	if _, err := s.Pool.Exec(ctx, `
		insert into gateway.budget_counters
			(scope, "window", window_start, tokens_in, tokens_out, cost_micros, reservations, reserved_at, updated_at)
		values ($1, $2, $3, $4, $5, $6, greatest(0, $7::bigint), now(), now())
		on conflict (scope, "window", window_start) do update
		set tokens_in = gateway.budget_counters.tokens_in + excluded.tokens_in,
		    tokens_out = gateway.budget_counters.tokens_out + excluded.tokens_out,
		    cost_micros = gateway.budget_counters.cost_micros + excluded.cost_micros,
		    reservations = greatest(0, gateway.budget_counters.reservations + excluded.reservations),
		    reserved_at = now(),
		    updated_at = now()`,
		scope, string(w), start.UTC(), inDelta, outDelta, costDelta, reservedDelta,
	); err != nil {
		return fmt.Errorf("outbox: budget reconcile: %w", err)
	}
	return nil
}

// LoadCounter reads the durable truth for one scope/window; ok=false means
// no row exists yet.
func (s *Store) LoadCounter(ctx context.Context, scope string, w budget.Window, start time.Time) (budget.CounterState, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, budgetWriteTimeout)
	defer cancel()
	var st budget.CounterState
	err := s.Pool.QueryRow(ctx, `
		select tokens_in + tokens_out, reservations, cost_micros, reserved_at
		from gateway.budget_counters
		where scope = $1 and "window" = $2 and window_start = $3`,
		scope, string(w), start.UTC(),
	).Scan(&st.Committed, &st.Reserved, &st.CostMicros, &st.ReservedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return budget.CounterState{}, false, nil
	}
	if err != nil {
		return budget.CounterState{}, false, fmt.Errorf("outbox: budget load: %w", err)
	}
	return st, true, nil
}

// SweepReservations reclaims holds whose reservation activity predates the
// expiry bound (crash recovery, §5.4 point 3).
func (s *Store) SweepReservations(ctx context.Context, olderThan time.Time) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, budgetWriteTimeout)
	defer cancel()
	tag, err := s.Pool.Exec(ctx, `
		update gateway.budget_counters
		set reservations = 0, updated_at = now()
		where reservations > 0 and reserved_at < $1`, olderThan.UTC())
	if err != nil {
		return 0, fmt.Errorf("outbox: budget sweep: %w", err)
	}
	return tag.RowsAffected(), nil
}
