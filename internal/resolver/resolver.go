// Package resolver anchors 8443 authn (§5.8): the bearer token is
// verified against the gateway's own ES256 keyset, then checked
// against the durable lease state through a per-replica 5 s cache — a
// bound that keeps the hot path off Postgres while
// revocations propagate. With no revoke writer shipped, the cache
// TTL plus the ≤15 min token TTL are the documented revocation bound.
package resolver

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/server"
)

// StatusSource is the durable lease-state seam (lease.Store when
// Postgres is wired). ErrUnknownLease-shaped misses cache like
// non-active statuses; transient errors are never cached — they deny
// the request and re-query on the next one.
type StatusSource interface {
	StatusByTokenHash(ctx context.Context, tokenHash []byte) (status, audience string, err error)
}

// Options builds a Resolver.
type Options struct {
	// Keys is the full verify set (current + previous, §5.8 dual-key
	// overlap): first signs, all verify.
	Keys []lease.VerifyKey
	// Status is the durable lease lookup. Required.
	Status StatusSource
	// Now overrides the clock (tests).
	Now func() time.Time
	// TTL overrides the 5 s status-cache bound (tests).
	TTL time.Duration
}

const defaultTTL = 5 * time.Second

type entry struct {
	active  bool
	expires time.Time
}

// Resolver implements server.LeaseResolver. Safe for concurrent use.
type Resolver struct {
	keys   []lease.VerifyKey
	status StatusSource
	now    func() time.Time
	ttl    time.Duration

	mu    sync.Mutex
	cache map[string]entry
}

// New builds the resolver. A missing keyset or status source is a
// construction error — an unusable resolver must fail startup, not
// degrade into silent denial or (worse) a fail-open path.
func New(o Options) (*Resolver, error) {
	if len(o.Keys) == 0 {
		return nil, errors.New("resolver: no verify keys")
	}
	if o.Status == nil {
		return nil, errors.New("resolver: no lease status source")
	}
	ttl := o.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Resolver{keys: o.Keys, status: o.Status, now: now, ttl: ttl, cache: map[string]entry{}}, nil
}

// Resolve verifies the token's signature and binding (kid-pinned,
// ES256-only), then the lease is active through the 5 s cache. Every
// failure is the same denial: the caller learns nothing about why.
func (r *Resolver) Resolve(ctx context.Context, token string) (*server.Lease, error) {
	claims, err := lease.Verify(r.keys, token, r.now())
	if err != nil {
		return nil, err
	}
	if !r.active(ctx, token) {
		return nil, lease.ErrInvalidToken
	}
	rel, ok := parseReleaseRef(claims.ReleaseRef, claims.ReleaseDigest)
	if !ok {
		return nil, lease.ErrInvalidToken
	}
	return &server.Lease{
		LeaseID:       claims.LeaseID,
		ReleaseRef:    claims.ReleaseRef,
		ReleaseDigest: claims.ReleaseDigest,
		WorkspaceID:   claims.WorkspaceID,
		ProjectID:     claims.ProjectID,
		RunID:         claims.RunID,
		Audiences:     claims.Aud,
		ExpiresAt:     time.Unix(claims.Expires, 0).UTC(),
		Release:       rel,
	}, nil
}

// active consults the TTL cache; a miss (or expiry) re-queries. Only
// definitive states cache — a transient store error denies this
// request without poisoning the 5 s window.
func (r *Resolver) active(ctx context.Context, token string) bool {
	hash := lease.TokenHash(token)
	key := string(hash)
	now := r.now()
	r.mu.Lock()
	if e, ok := r.cache[key]; ok && now.Before(e.expires) {
		r.mu.Unlock()
		return e.active
	}
	r.mu.Unlock()

	status, _, err := r.status.StatusByTokenHash(ctx, hash)
	definitive := err == nil || errors.Is(err, lease.ErrUnknownLease)
	active := err == nil && status == "active"
	if definitive {
		r.mu.Lock()
		if len(r.cache) > 8192 {
			for k, e := range r.cache {
				if !now.Before(e.expires) {
					delete(r.cache, k)
				}
			}
		}
		r.cache[key] = entry{active: active, expires: now.Add(r.ttl)}
		r.mu.Unlock()
	}
	return active
}

// parseReleaseRef renders the metering identity from the minted ref.
// The 9443 mint enforces three slash-separated segments
// (cluster/ns/name); a principal-session lease ("sa/<ns>/<name>",
// token exchange) parses the same way with "sa" in the cluster slot,
// marking the record session-attributed rather than release-pinned.
func parseReleaseRef(ref, digest string) (metering.ReleaseRef, bool) {
	parts := strings.Split(ref, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return metering.ReleaseRef{}, false
	}
	return metering.ReleaseRef{Cluster: parts[0], Namespace: parts[1], Name: parts[2], Digest: digest}, true
}
