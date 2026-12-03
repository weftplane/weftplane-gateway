package outbox

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Durable Idempotency-Key dedup for the non-streaming
// completion endpoint (§5.1/§5.2), mirroring iam.idempotency_keys
// claim/settle. The claim row's response_status=0 marks in-flight;
// completion is a conditional UPDATE so a replay race cannot overwrite a
// settled result. A 24h TTL bounds the replay window; the claim's guarded
// upsert reclaims expired claims atomically.

var (
	// ErrKeyReuse: same key, different request.
	ErrKeyReuse = errors.New("outbox: idempotency key reused with different request")
	// ErrInFlight: the key is claimed by a request that has not settled.
	ErrInFlight = errors.New("outbox: idempotency request in flight")
)

// Replay is the stored result of the request that first held the key.
type Replay struct {
	Status      int
	Body        []byte
	ContentType string
}

// IdempotencyTTL is the §5.1 replay window.
const IdempotencyTTL = 24 * time.Hour

// ClaimIdempotent inserts the in-flight claim for the (lease-scoped) key
// and returns nil when this request owns it. A live existing claim replays
// (matching request_hash) or refuses (mismatch / still in flight); an
// expired claim is reclaimed atomically by the upsert's guard.
func (s *Store) ClaimIdempotent(ctx context.Context, keyHash, requestHash []byte, leaseID string) (*Replay, error) {
	var status int
	var body []byte
	var held []byte
	var ctype string
	err := s.Pool.QueryRow(ctx, `
		insert into gateway.idempotency_keys (key_hash, request_hash, response_status, response_body, lease_id, expires_at)
		values ($1, $2, 0, '\x'::bytea, $4, now() + make_interval(secs => $3))
		on conflict (key_hash) do update
		  set request_hash = $2, response_status = 0,
		      response_body = '\x'::bytea,
		      response_content_type = '',
		      expires_at = now() + make_interval(secs => $3)
		  where gateway.idempotency_keys.expires_at < now()
		returning response_status, response_body`,
		keyHash, requestHash, IdempotencyTTL.Seconds(), leaseID,
	).Scan(&status, &body)
	if err == nil {
		// We own the key (fresh or reclaimed): no prior result.
		return nil, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	// Lost the insert: someone else holds the key. A different request_hash
	// is a reuse refusal, never a replay.
	err = s.Pool.QueryRow(ctx, `
		select request_hash, response_status, response_body, response_content_type
		  from gateway.idempotency_keys where key_hash = $1`,
		keyHash).Scan(&held, &status, &body, &ctype)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInFlight // reclaimed concurrently; treat as unsettled
	}
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(held, requestHash) {
		return nil, ErrKeyReuse
	}
	if status == 0 {
		return nil, ErrInFlight
	}
	return &Replay{Status: status, Body: body, ContentType: ctype}, nil
}

// CompleteIdempotent settles the claim; a replay that raced the completion
// is ignored (the stored result stands).
func (s *Store) CompleteIdempotent(ctx context.Context, keyHash []byte, status int, body []byte, contentType string) error {
	tag, err := s.Pool.Exec(ctx, `
		update gateway.idempotency_keys
		   set response_status = $2, response_body = $3, response_content_type = $4
		 where key_hash = $1 and response_status = 0`,
		keyHash, status, body, contentType)
	if err != nil {
		return err
	}
	_ = tag.RowsAffected() // zero: a concurrent replay settled first
	return nil
}

// ReleaseIdempotent drops an unsettled claim — the rate-limited path
// (per-replica rejections stand, they are not deduped), leaving
// the key free for an immediate retry.
func (s *Store) ReleaseIdempotent(ctx context.Context, keyHash []byte) error {
	_, err := s.Pool.Exec(ctx,
		`delete from gateway.idempotency_keys where key_hash = $1 and response_status = 0`, keyHash)
	return err
}

// PurgeIdempotency deletes expired claims (called from the hourly
// maintenance sweep — without it every distinct key ever presented
// persists forever with its full response body). The one-hour grace
// after expiry lets a straggler replay get the definitive stored
// outcome rather than a silent re-execution.
func (s *Store) PurgeIdempotency(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx,
		`delete from gateway.idempotency_keys where expires_at < now() - interval '1 hour'`)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
