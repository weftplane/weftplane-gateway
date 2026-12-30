// Package vault resolves provider keys and MCP upstream credentials
// (docs/design-gateway.md §7.2). The Gateway is the only reader of
// credential Secrets: production resolves labeled Secrets from the
// `weftplane-keys` namespace (label matching is an application-layer
// invariant — requests resolve only Secrets labeled
// weftplane.io/gateway-credential + workspace-id); the env-backed
// reader ships for local development and tests, plus the TTL cache
// env-backed reader for local development and tests, plus the TTL cache
// (plaintext cached ≤ 5 minutes, never logged or emitted).
package vault

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// ErrUnavailable denies resolution — the caller fails the request closed
// (provider-unavailable), never falls back to a request-supplied key.
var ErrUnavailable = errors.New("vault: credential unavailable")

// ErrAbsent marks a credential that is not configured. It still wraps
// ErrUnavailable for callers that fail closed on every resolution error.
var ErrAbsent = fmt.Errorf("%w: absent", ErrUnavailable)

// KeySource resolves one provider key per request (§5.2: never from
// request input, never cached beyond an in-memory TTL of 5 minutes).
type KeySource interface {
	Key(ctx context.Context, workspace, provider string) (string, error)
}

// EnvReader reads provider keys from WFP_PROVIDER_KEY_{PROVIDER} (local
// development and test posture only — the chart never renders key
// material and production wires the labeled-Secret reader, §7.2).
type EnvReader struct{}

// envName maps provider names to env keys.
func envName(provider string) string {
	return "WFP_PROVIDER_KEY_" + strings.ToUpper(strings.ReplaceAll(provider, "-", "_"))
}

// Key implements KeySource.
func (EnvReader) Key(_ context.Context, _, provider string) (string, error) {
	v := os.Getenv(envName(provider))
	if v == "" {
		return "", fmt.Errorf("%w: %s", ErrAbsent, envName(provider))
	}
	return v, nil
}

// CachedReader wraps a KeySource with the §7.2 TTL (plaintext in memory
// ≤ 5 minutes). Cache key is (workspace, provider) — per-workspace
// vaulting means no cross-workspace lookup exists to collide.
type CachedReader struct {
	Source KeySource
	TTL    time.Duration
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]cachedKey
}

type cachedKey struct {
	value  string
	cached time.Time
}

// NewCachedReader builds the 5-minute cache (§7.2).
func NewCachedReader(src KeySource) *CachedReader {
	return &CachedReader{Source: src, TTL: 5 * time.Minute, now: time.Now, entries: map[string]cachedKey{}}
}

// SetClock overrides the clock (tests).
func (c *CachedReader) SetClock(now func() time.Time) { c.now = now }

// Key implements KeySource.
func (c *CachedReader) Key(ctx context.Context, workspace, provider string) (string, error) {
	ck := workspace + "\x00" + provider
	c.mu.Lock()
	if hit, ok := c.entries[ck]; ok && c.now().Sub(hit.cached) < c.TTL {
		c.mu.Unlock()
		return hit.value, nil
	}
	c.mu.Unlock()
	v, err := c.Source.Key(ctx, workspace, provider)
	if err != nil {
		return "", err
	}
	c.mu.Lock()
	c.entries[ck] = cachedKey{value: v, cached: c.now()}
	c.mu.Unlock()
	return v, nil
}
