//go:build livepg

package outbox

// Live verification against a real Postgres — the unit suite stays
// dependency-free:
//
//	OUTBOX_TEST_DSN=postgres://gateway:pass@localhost:5432/weftplane \
//	  go test -tags livepg ./internal/outbox/
//
// Requires a role able to create the gateway schema; drop it first for
// a from-scratch run: drop schema if exists gateway cascade;

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/weftplane/weftplane-gateway/internal/metering"
)

func liveStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("OUTBOX_TEST_DSN")
	if dsn == "" {
		t.Skip("OUTBOX_TEST_DSN not set")
	}
	pool, err := pgxpool.New(context.Background(), dsn)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	st := &Store{Pool: pool}
	t.Cleanup(pool.Close)
	return st
}

func TestLiveMigratePutFetchMarkPurge(t *testing.T) {
	st := liveStore(t)
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if err := st.EnsurePartitions(ctx, time.Now()); err != nil {
		t.Fatalf("partitions: %v", err)
	}

	rec := metering.Record{
		UsageSchemaVersion: 1,
		Time:               time.Now().UTC(),
		RequestID:          "livepg-1",
		Class:              metering.ClassModel,
		WorkspaceID:        "01936d0e-8f2f-7cc0-9d55-4b6fc2a7e3a1",
		Release: metering.ReleaseRef{
			Cluster: "dev", Namespace: "ai-agents", Name: "sre-assistant",
			Digest: "sha256:7f3a1b0c9d8e2f4a6b8c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a",
		},
		Provider: "anthropic", Model: "claude-haiku-5-5",
		TokensIn: 120, TokensOut: 80, UsageSource: "provider-reported",
		Enforcement: metering.Enforcement{Mode: "gateway", BudgetScopes: []string{"ws:default"}},
	}
	if err := st.Put(ctx, rec); err != nil {
		t.Fatalf("put: %v", err)
	}

	rows, err := st.FetchBatch(ctx, 10)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	var id string
	var emitted time.Time
	var got metering.Record
	for _, r := range rows {
		if r.Record.RequestID == "livepg-1" {
			id, emitted, got = r.ID, r.EmittedAt, r.Record
		}
	}
	if id == "" {
		t.Fatal("inserted record not in fetch batch")
	}
	if got.TokensIn != 120 || got.Enforcement.Mode != "gateway" || len(got.Enforcement.BudgetScopes) != 1 {
		t.Errorf("payload round-trip damaged: %+v", got)
	}
	if n, err := st.Backlog(ctx); err != nil || n < 1 {
		t.Errorf("backlog = %d, %v; want >= 1", n, err)
	}

	if err := st.MarkFlushed(ctx, id, emitted); err != nil {
		t.Fatalf("mark: %v", err)
	}
	if err := st.MarkFlushed(ctx, id, emitted); err == nil {
		t.Error("double mark must fail (row already flushed)")
	}
	if rows2, _ := st.FetchBatch(ctx, 10); containsID(rows2, id) {
		t.Error("marked row must not refetch")
	}

	// Second record: flush, then purge both flushed rows.
	if err := st.Put(ctx, rec); err != nil {
		t.Fatalf("put2: %v", err)
	}
	rows3, _ := st.FetchBatch(ctx, 10)
	for _, r := range rows3 {
		if r.Record.RequestID == "livepg-1" {
			if err := st.MarkFlushed(ctx, r.ID, r.EmittedAt); err != nil {
				t.Fatal(err)
			}
		}
	}
	n, err := st.Purge(ctx, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatalf("purge: %v", err)
	}
	if n < 2 {
		t.Errorf("purge removed %d rows, want >= 2 (both flushed records)", n)
	}
}

func containsID(rows []metering.OutboxRow, id string) bool {
	for _, r := range rows {
		if r.ID == id {
			return true
		}
	}
	return false
}

func TestLiveUUIDv7Shape(t *testing.T) {
	a, err := newUUIDv7()
	if err != nil {
		t.Fatal(err)
	}
	// 8-4-4-4-12; version nibble 7 at position 14; RFC variant 8/9/a/b at 19.
	if len(a) != 36 || a[14] != '7' || !strings.ContainsRune("89ab", rune(a[19])) {
		t.Errorf("not uuidv7-shaped: %q", a)
	}
	b, _ := newUUIDv7()
	if a == b {
		t.Error("uuid collision")
	}
}

// TestLiveConcurrentMigrate exercises the replica-start race: two fresh
// pools racing Migrate on a schema-less database. Before the 23505
// tolerance the loser crashed on duplicate pg_namespace rows.
func TestLiveConcurrentMigrate(t *testing.T) {
	dsn := os.Getenv("OUTBOX_TEST_DSN")
	if dsn == "" {
		t.Skip("OUTBOX_TEST_DSN not set")
	}
	ctx := context.Background()
	var mu sync.Mutex
	var firstErr error
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
				return
			}
			defer pool.Close()
			st := &Store{Pool: pool}
			err = st.Migrate(ctx)
			mu.Lock()
			if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	if firstErr != nil {
		t.Fatalf("concurrent migrate: %v", firstErr)
	}
}
