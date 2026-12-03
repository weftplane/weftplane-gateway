package lease

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrUnknownLease is returned when no row matches the lookup — unknown
// credential or untracked release. Callers deny (fail closed).
var ErrUnknownLease = errors.New("lease: unknown lease")

// Store operates the gateway.leases registry (§4.1) on the shared
// gateway-schema pool (owned by outbox.Store, which also runs the
// embedded migrations).
type Store struct{ Pool *pgxpool.Pool }

// newUUIDv7 returns a time-ordered UUID (RFC 9562) — hand-rolled to
// keep the dependency set at pgx only (the outbox store pattern). The
// PK is generated in Go so the minted token's `sub` and the row id are
// the same value with no read-back.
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

// EnsureLease returns the id of the lease for (releaseRef, digest),
// creating the row lazily (§5.8: created on the first authenticated
// refresh). Two concurrent first-refreshes race benignly: the loser of
// the insert re-selects. workspaceID must be resolved by the caller —
// the column is NOT NULL and no gateway-local source is authoritative
// (raised to the lead; refresh fails closed without it).
func (s *Store) EnsureLease(ctx context.Context, releaseRef, digest, workspaceID string, projectID *string) (string, error) {
	var id string
	err := s.Pool.QueryRow(ctx,
		`select id from gateway.leases where release_ref = $1 and release_digest = $2`,
		releaseRef, digest).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("lease: select: %w", err)
	}
	newID, err := newUUIDv7()
	if err != nil {
		return "", err
	}
	ws, err := parseUUID(workspaceID)
	if err != nil {
		return "", err
	}
	var pj *string
	if projectID != nil && *projectID != "" {
		v, err := parseUUID(*projectID)
		if err != nil {
			return "", err
		}
		pj = &v
	}
	// The pre-bind token_hash placeholder is unique per attempt (digest
	// of the id): the unique constraint never fires spuriously, so the
	// only silent conflict is the targeted (ref, digest) race.
	placeholder := sha256.Sum256([]byte(newID))
	if _, err := s.Pool.Exec(ctx,
		`insert into gateway.leases (id, release_ref, release_digest, workspace_id, project_id, audience, token_hash)
		 values ($1, $2, $3, $4, $5, '', $6)
		 on conflict (release_ref, release_digest) do nothing`,
		newID, releaseRef, digest, ws, pj, placeholder[:]); err != nil {
		return "", fmt.Errorf("lease: insert: %w", err)
	}
	err = s.Pool.QueryRow(ctx,
		`select id from gateway.leases where release_ref = $1 and release_digest = $2`,
		releaseRef, digest).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("lease: re-select: %w", err)
	}
	return id, nil
}

// BindToken rebinds the lease's live credential and audience set after
// a mint (§4.1: at most one live token per lease — the old token dies
// here, not at its exp). A revoked lease is resurrected only here: the
// caller has already verified the digest against the live AgentRelease,
// so a refresh is legitimate even after a prior generation's revoke.
func (s *Store) BindToken(ctx context.Context, leaseID string, tokenHash []byte, audience string, expiresAt *time.Time) error {
	ct, err := s.Pool.Exec(ctx,
		`update gateway.leases
		   set token_hash = $2, audience = $3, status = 'active', revoked_at = null, expires_at = coalesce($4, expires_at)
		 where id = $1`,
		leaseID, tokenHash, audience, expiresAt)
	if err != nil {
		return fmt.Errorf("lease: bind: %w", err)
	}
	if ct.RowsAffected() == 0 {
		return ErrUnknownLease
	}
	return nil
}

// StatusByTokenHash is the resolver's at-rest lookup (§5.8 validation:
// stateless signature verify + lease-status check against the 5s
// per-replica cache). Empty audience means the row carries no audiences.
func (s *Store) StatusByTokenHash(ctx context.Context, tokenHash []byte) (status, audience string, err error) {
	err = s.Pool.QueryRow(ctx,
		`select status, audience from gateway.leases where token_hash = $1`,
		tokenHash).Scan(&status, &audience)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", ErrUnknownLease
	}
	if err != nil {
		return "", "", fmt.Errorf("lease: status lookup: %w", err)
	}
	return status, audience, nil
}

// RevokeByReleaseRef marks every active lease for the release revoked
// (§5.8: the AgentRelease was deleted or observed terminal). Returns
// the number of rows revoked — zero is a normal informer race, not an
// error.
func (s *Store) RevokeByReleaseRef(ctx context.Context, releaseRef string) (int64, error) {
	ct, err := s.Pool.Exec(ctx,
		`update gateway.leases set status = 'revoked', revoked_at = now()
		  where release_ref = $1 and status = 'active'`,
		releaseRef)
	if err != nil {
		return 0, fmt.Errorf("lease: revoke: %w", err)
	}
	return ct.RowsAffected(), nil
}

// RevokeByID revokes one lease by its UUID (Core-mediated teardown,
// §5.5: the lease-revocation event names its target). Idempotent — a
// revoked or unknown id affects zero rows, which is not an error.
func (s *Store) RevokeByID(ctx context.Context, leaseID string) (int64, error) {
	id, err := parseUUID(leaseID)
	if err != nil {
		return 0, err
	}
	ct, err := s.Pool.Exec(ctx,
		`update gateway.leases set status = 'revoked', revoked_at = now()
		  where id = $1 and status = 'active'`,
		id)
	if err != nil {
		return 0, fmt.Errorf("lease: revoke by id: %w", err)
	}
	return ct.RowsAffected(), nil
}

// RevokeByAudience revokes every active lease whose granted audience
// set contains the named audience (§5.5 teardown: Core knows the run's
// wp:sbx:{runId} class, not the lease UUIDs). The audience string is
// embedded into a LIKE pattern, so wildcard metacharacters are refused
// rather than widened. Idempotent — zero rows is not an error.
func (s *Store) RevokeByAudience(ctx context.Context, audience string) (int64, error) {
	if audience == "" || strings.ContainsAny(audience, "%_\\") {
		return 0, fmt.Errorf("lease: invalid revoke audience %q", audience)
	}
	ct, err := s.Pool.Exec(ctx,
		`update gateway.leases set status = 'revoked', revoked_at = now()
		  where status = 'active'
		    and (',' || audience || ',') like '%,' || $1 || ',%'`,
		audience)
	if err != nil {
		return 0, fmt.Errorf("lease: revoke by audience: %w", err)
	}
	return ct.RowsAffected(), nil
}

// parseUUID guards the uuid-typed columns: Postgres would reject a
// malformed string with a 22P05 that reads like a data bug, not a
// request fault.
func parseUUID(s string) (string, error) {
	const hexDigits = "0123456789abcdef"
	normalized := strings.ToLower(s)
	if len(normalized) != 36 ||
		normalized[8] != '-' || normalized[13] != '-' || normalized[18] != '-' || normalized[23] != '-' {
		return "", fmt.Errorf("lease: workspace_id %q is not a UUID", s)
	}
	for i, r := range normalized {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			continue
		}
		if !strings.ContainsRune(hexDigits, r) {
			return "", fmt.Errorf("lease: workspace_id %q is not a UUID", s)
		}
	}
	return normalized, nil
}
