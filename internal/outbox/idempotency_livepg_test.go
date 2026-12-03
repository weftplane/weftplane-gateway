//go:build livepg

package outbox

// Live verification of the claim/settle SQL against real
// Postgres (the guarded-upsert semantics below cannot be exercised on a
// fake):
//
//	OUTBOX_TEST_DSN=postgres://gateway:pass@localhost:5432/weftplane \
//	  go test -tags livepg ./internal/outbox/ -run TestLiveIdempotency

import (
	"context"
	"testing"
	"time"
)

func TestLiveIdempotencyPurgeExpired(t *testing.T) {
	st := liveStore(t)
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	key := []byte("live-idem-key-purge")
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.idempotency_keys where key_hash = $1`, key)
	})

	if _, err := st.ClaimIdempotent(ctx, key, []byte("req"), "lease-1"); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// Inside the grace window: not purged.
	if _, err := st.Pool.Exec(ctx,
		`update gateway.idempotency_keys set expires_at = now() - interval '30 minutes' where key_hash = $1`, key); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PurgeIdempotency(ctx); err != nil || n != 0 {
		t.Fatalf("grace-window purge = %d, %v; want 0", n, err)
	}
	// Past the grace window: purged.
	if _, err := st.Pool.Exec(ctx,
		`update gateway.idempotency_keys set expires_at = now() - interval '2 hours' where key_hash = $1`, key); err != nil {
		t.Fatal(err)
	}
	if n, err := st.PurgeIdempotency(ctx); err != nil || n != 1 {
		t.Fatalf("expired purge = %d, %v; want 1", n, err)
	}
}

func TestLiveIdempotencyClaimSettleReplay(t *testing.T) {
	st := liveStore(t)
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	key := []byte("live-idem-key-1")
	req1 := []byte("request-hash-1")
	req2 := []byte("request-hash-2")
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.idempotency_keys where key_hash = $1`, key)
	})

	// First claim owns the key.
	if r, err := st.ClaimIdempotent(ctx, key, req1, "lease-1"); err != nil || r != nil {
		t.Fatalf("first claim: replay=%v err=%v, want owned", r, err)
	}
	// Same key, unsettled → conflict.
	if _, err := st.ClaimIdempotent(ctx, key, req1, "lease-1"); err != ErrInFlight {
		t.Fatalf("in-flight claim: err=%v, want ErrInFlight", err)
	}
	// Same key, different request → reuse refusal (never a replay).
	if _, err := st.ClaimIdempotent(ctx, key, req2, "lease-1"); err != ErrKeyReuse {
		t.Fatalf("mismatch claim: err=%v, want ErrKeyReuse", err)
	}

	// Settle, then the matching request replays the stored result
	// (status, body, and content type).
	if err := st.CompleteIdempotent(ctx, key, 200, []byte(`{"ok":true}`), "application/json"); err != nil {
		t.Fatalf("complete: %v", err)
	}
	r, err := st.ClaimIdempotent(ctx, key, req1, "lease-1")
	if err != nil {
		t.Fatalf("replay claim: %v", err)
	}
	if r == nil || r.Status != 200 || string(r.Body) != `{"ok":true}` || r.ContentType != "application/json" {
		t.Fatalf("replay = %+v, want 200 {\"ok\":true} application/json", r)
	}

	// A mismatch against a settled claim is still a refusal.
	if _, err := st.ClaimIdempotent(ctx, key, req2, "lease-1"); err != ErrKeyReuse {
		t.Fatalf("settled mismatch: err=%v, want ErrKeyReuse", err)
	}
}

func TestLiveIdempotencyReleaseUnblocksRetry(t *testing.T) {
	st := liveStore(t)
	ctx := context.Background()

	key := []byte("live-idem-key-2")
	req := []byte("request-hash")
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.idempotency_keys where key_hash = $1`, key)
	})

	if _, err := st.ClaimIdempotent(ctx, key, req, "lease-1"); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// The 429 path: the claim is dropped, the key immediately retryable.
	if err := st.ReleaseIdempotent(ctx, key); err != nil {
		t.Fatalf("release: %v", err)
	}
	if r, err := st.ClaimIdempotent(ctx, key, req, "lease-1"); err != nil || r != nil {
		t.Fatalf("post-release claim: replay=%v err=%v, want fresh ownership", r, err)
	}
}

func TestLiveIdempotencyExpiredClaimReclaimed(t *testing.T) {
	st := liveStore(t)
	ctx := context.Background()

	key := []byte("live-idem-key-3")
	req1 := []byte("request-hash-1")
	req2 := []byte("request-hash-2")
	t.Cleanup(func() {
		_, _ = st.Pool.Exec(context.Background(),
			`delete from gateway.idempotency_keys where key_hash = $1`, key)
	})

	if _, err := st.ClaimIdempotent(ctx, key, req1, "lease-1"); err != nil {
		t.Fatalf("claim: %v", err)
	}
	// Age the claim past its TTL, then a different request reclaims it
	// atomically (the upsert's expires_at guard) — no refusal.
	if _, err := st.Pool.Exec(ctx,
		`update gateway.idempotency_keys set expires_at = now() - interval '1s' where key_hash = $1`, key); err != nil {
		t.Fatalf("backdate: %v", err)
	}
	if r, err := st.ClaimIdempotent(ctx, key, req2, "lease-1"); err != nil || r != nil {
		t.Fatalf("reclaim: replay=%v err=%v, want owned by the new request", r, err)
	}
	// The reclaimed row carries the new request hash and a live TTL.
	var expires time.Time
	var reqHash []byte
	if err := st.Pool.QueryRow(ctx,
		`select request_hash, expires_at from gateway.idempotency_keys where key_hash = $1`, key,
	).Scan(&reqHash, &expires); err != nil {
		t.Fatalf("row: %v", err)
	}
	if string(reqHash) != string(req2) {
		t.Errorf("reclaimed row kept the old request hash")
	}
	if !expires.After(time.Now()) {
		t.Errorf("reclaimed row expires in the past: %s", expires)
	}
}

func TestLivePurgeFlushedIndexExists(t *testing.T) {
	st := liveStore(t)
	ctx := context.Background()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	var n int
	if err := st.Pool.QueryRow(ctx,
		`select count(*) from pg_indexes
		  where schemaname = 'gateway' and indexname = 'usage_outbox_flushed_idx'`,
	).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatal("the purge partial index is missing — the hourly sweep seq-scans")
	}
}
