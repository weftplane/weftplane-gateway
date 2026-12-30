// Package outbox owns the Postgres gateway schema — the durable
// write-behind boundary for §5.5 metering (single-writer per
// schema, own DB role). Embedded expand-only migrations apply in
// filename order, recorded in gateway.schema_migrations — the core/lens
// store pattern.
//
// Rows persist at Emit time (Put) and drain via the metering flush loop
// (FetchBatch/MarkFlushed). Concurrent replicas may double-fetch a row
// in the window before its mark: re-sending is a no-op under Lens's
// canonical-record-hash dedup (the 202-ack contract), so no row locks
// span the network call.
package outbox

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/weftplane/weftplane-gateway/internal/metering"
)

//go:embed schema/*.sql
var schemaFS embed.FS

// bootstrap creates the gateway schema and the migrations ledger before
// any migration file runs. Multi-statement, parameter-less Exec takes
// the simple protocol in pgx v5.
const bootstrap = `create schema if not exists gateway;
create table if not exists gateway.schema_migrations (
	name text primary key,
	applied_at timestamptz not null default now()
);`

// putTimeout bounds the Emit-path insert: metering must never stall the
// request path behind a stalled database (§5.5 write-behind).
const putTimeout = 5 * time.Second

// Store is the gateway-schema Postgres store.
type Store struct {
	Pool *pgxpool.Pool
}

// New connects a pool from decomposed settings — the chart wires them
// as separate env, so no DSN string is ever assembled from unescaped
// parts. Reachability is verified before returning (fail-closed startup).
func New(ctx context.Context, host string, port uint16, database, user, password string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig("")
	if err != nil {
		return nil, fmt.Errorf("outbox: parse config: %w", err)
	}
	cfg.ConnConfig.Host, cfg.ConnConfig.Port = host, port
	cfg.ConnConfig.Database, cfg.ConnConfig.User, cfg.ConnConfig.Password = database, user, password
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("outbox: connect: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("outbox: ping: %w", err)
	}
	return &Store{Pool: pool}, nil
}

// Close releases the pool.
func (s *Store) Close() { s.Pool.Close() }

// Ping verifies reachability (readyz).
func (s *Store) Ping(ctx context.Context) error { return s.Pool.Ping(ctx) }

// schemaRace reports errors that concurrent idempotent DDL can raise
// (duplicate catalog rows → 23505; duplicate partition table → 42P07).
func schemaRace(err error) bool {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return false
	}
	return pgErr.Code == "23505" || pgErr.Code == "42P07"
}

// Migrate applies embedded migrations in filename order, expand-only.
// Applied files are recorded in gateway.schema_migrations; the DDL is
// idempotent so an apply-crash before the record write re-runs
// harmlessly. Partitions are code-managed (date-dependent) — see
// EnsurePartitions.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.Pool.Exec(ctx, bootstrap); err != nil {
		// Concurrent replica starts can lose the create-if-not-exists race
		// inside the multi-statement bootstrap (duplicate pg_namespace/
		// pg_type rows → 23505), rolling the whole batch back. Every
		// statement is idempotent, so one retry resolves it.
		if !schemaRace(err) {
			return fmt.Errorf("outbox: bootstrap: %w", err)
		}
		if _, err := s.Pool.Exec(ctx, bootstrap); err != nil {
			return fmt.Errorf("outbox: bootstrap: %w", err)
		}
	}
	entries, err := fs.Glob(schemaFS, "schema/*.sql")
	if err != nil {
		return fmt.Errorf("outbox: glob: %w", err)
	}
	sort.Strings(entries)
	for _, name := range entries {
		var exists bool
		if err := s.Pool.QueryRow(ctx,
			`select exists(select 1 from gateway.schema_migrations where name = $1)`, name,
		).Scan(&exists); err != nil {
			return fmt.Errorf("outbox: check %s: %w", name, err)
		}
		if exists {
			continue
		}
		sql, err := fs.ReadFile(schemaFS, name)
		if err != nil {
			return fmt.Errorf("outbox: read %s: %w", name, err)
		}
		if _, err := s.Pool.Exec(ctx, string(sql)); err != nil {
			// Concurrent applies race inside CREATE TABLE IF NOT EXISTS
			// itself (duplicate pg_type rows → 23505) and in partition
			// DDL (duplicate table → 42P07) — the DDL is idempotent, so
			// one retry resolves it, mirroring bootstrap/EnsurePartitions.
			if !schemaRace(err) {
				return fmt.Errorf("outbox: apply %s: %w", name, err)
			}
			if _, err := s.Pool.Exec(ctx, string(sql)); err != nil {
				return fmt.Errorf("outbox: apply %s: %w", name, err)
			}
		}
		// Concurrent replica starts can both pass the exists check.
		if _, err := s.Pool.Exec(ctx,
			`insert into gateway.schema_migrations (name) values ($1) on conflict (name) do nothing`, name,
		); err != nil {
			return fmt.Errorf("outbox: record %s: %w", name, err)
		}
	}
	return nil
}

// EnsurePartitions creates the monthly partitions covering [now,
// now+2 months) if absent — inserts into a range-partitioned table fail
// without a matching partition, so the maintenance sweep runs this every
// tick (a cheap no-op when present).
func (s *Store) EnsurePartitions(ctx context.Context, now time.Time) error {
	// Partition months derive from UTC: Put writes time.Now().UTC(), so a
	// TZ-ahead host inside the local/UTC month-boundary window must create
	// the UTC-month partition or every insert fails "no partition".
	now = now.UTC()
	for i := 0; i < 2; i++ {
		start := time.Date(now.Year(), now.Month()+time.Month(i), 1, 0, 0, 0, 0, time.UTC)
		end := start.AddDate(0, 1, 0)
		for _, tbl := range []struct{ table, prefix string }{
			{"gateway.usage_outbox", "gateway.usage_outbox_p_"},
			{"gateway.budget_counters", "gateway.budget_counters_p_"},
		} {
			name := fmt.Sprintf("%s%04d%02d", tbl.prefix, start.Year(), int(start.Month()))
			ddl := fmt.Sprintf(
				`create table if not exists %s partition of %s for values from ('%s') to ('%s')`,
				name, tbl.table, start.Format(time.RFC3339), end.Format(time.RFC3339))
			if _, err := s.Pool.Exec(ctx, ddl); err != nil {
				// A replica race can lose the IF NOT EXISTS check; the
				// winner's table satisfies the loser.
				var pgErr *pgconn.PgError
				if errors.As(err, &pgErr) && pgErr.Code == "42P07" {
					continue
				}
				return fmt.Errorf("outbox: partition %s: %w", name, err)
			}
		}
	}
	return nil
}

// Put persists one scrubbed record durably — the Emit-path write that
// makes the outbox the zero-loss boundary.
func (s *Store) Put(ctx context.Context, rec metering.Record) error {
	ctx, cancel := context.WithTimeout(ctx, putTimeout)
	defer cancel()
	payload, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("outbox: marshal: %w", err)
	}
	id, err := newUUIDv7()
	if err != nil {
		return fmt.Errorf("outbox: uuid: %w", err)
	}
	if _, err := s.Pool.Exec(ctx,
		`insert into gateway.usage_outbox (id, emitted_at, payload) values ($1, $2, $3)`,
		id, time.Now().UTC(), payload,
	); err != nil {
		return fmt.Errorf("outbox: insert: %w", err)
	}
	return nil
}

// FetchBatch returns up to n unflushed rows, oldest first.
func (s *Store) FetchBatch(ctx context.Context, n int) ([]metering.OutboxRow, error) {
	rows, err := s.Pool.Query(ctx, `
		select id::text, emitted_at, payload
		from gateway.usage_outbox
		where flushed_at is null
		order by emitted_at, id
		limit $1`, n)
	if err != nil {
		return nil, fmt.Errorf("outbox: fetch: %w", err)
	}
	defer rows.Close()

	var out []metering.OutboxRow
	for rows.Next() {
		var r metering.OutboxRow
		var payload []byte
		if err := rows.Scan(&r.ID, &r.EmittedAt, &payload); err != nil {
			return nil, fmt.Errorf("outbox: scan: %w", err)
		}
		if err := json.Unmarshal(payload, &r.Record); err != nil {
			return nil, fmt.Errorf("outbox: decode %s: %w", r.ID, err)
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("outbox: rows: %w", err)
	}
	return out, nil
}

// MarkFlushed marks a row delivered (flush completed post-ack — this
// includes terminal per-record rejects, which are done-never-retried).
// The null-guard makes concurrent marks idempotent.
func (s *Store) MarkFlushed(ctx context.Context, id string, emittedAt time.Time) error {
	tag, err := s.Pool.Exec(ctx,
		`update gateway.usage_outbox set flushed_at = now() where id = $1 and emitted_at = $2 and flushed_at is null`,
		id, emittedAt)
	if err != nil {
		return fmt.Errorf("outbox: mark %s: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("outbox: mark %s: row vanished (purged or already marked)", id)
	}
	return nil
}

// Backlog returns the unflushed row count (gateway_usage_flush_backlog,
// §9) — the partial index keeps this a cheap scan.
func (s *Store) Backlog(ctx context.Context) (int64, error) {
	var n int64
	if err := s.Pool.QueryRow(ctx,
		`select count(*) from gateway.usage_outbox where flushed_at is null`,
	).Scan(&n); err != nil {
		return 0, fmt.Errorf("outbox: backlog: %w", err)
	}
	return n, nil
}

// Purge deletes flushed rows older than the retention horizon (design:
// purged once flushed and acknowledged, default 24 h) and returns the
// rows removed.
func (s *Store) Purge(ctx context.Context, olderThan time.Time) (int64, error) {
	tag, err := s.Pool.Exec(ctx,
		`delete from gateway.usage_outbox where flushed_at < $1`, olderThan)
	if err != nil {
		return 0, fmt.Errorf("outbox: purge: %w", err)
	}
	return tag.RowsAffected(), nil
}

// newUUIDv7 returns a time-ordered UUID (RFC 9562): 48-bit unix
// millisecond prefix plus random bits — index locality for the outbox
// primary key. Hand-rolled to keep the dependency set at pgx only.
func newUUIDv7() (string, error) {
	var b [16]byte
	ms := uint64(time.Now().UnixMilli())
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	if _, err := rand.Read(b[6:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x70 // version 7
	b[8] = (b[8] & 0x3f) | 0x80 // RFC variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
