package vault

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestEnvReaderResolvesAndDenies(t *testing.T) {
	t.Setenv("WFP_PROVIDER_KEY_ANTHROPIC", "sk-test")
	t.Setenv("WFP_PROVIDER_KEY_AZURE_OPENAI", "az-key")
	var r EnvReader
	if k, err := r.Key(context.Background(), "ws", "anthropic"); err != nil || k != "sk-test" {
		t.Errorf("anthropic key = %q %v", k, err)
	}
	if k, err := r.Key(context.Background(), "ws", "azure-openai"); err != nil || k != "az-key" {
		t.Errorf("azure-openai key = %q %v", k, err)
	}
	if _, err := r.Key(context.Background(), "ws", "openai"); !errors.Is(err, ErrAbsent) || !errors.Is(err, ErrUnavailable) {
		t.Errorf("missing key must be ErrAbsent wrapping ErrUnavailable, got %v", err)
	}
}

type countingSource struct {
	mu     map[string]int
	errFor map[string]bool
}

func newCountingSource() *countingSource {
	return &countingSource{mu: map[string]int{}, errFor: map[string]bool{}}
}

func (c *countingSource) Key(_ context.Context, ws, provider string) (string, error) {
	c.mu[ws+"/"+provider]++
	if c.errFor[provider] {
		return "", ErrUnavailable
	}
	return "key-" + provider, nil
}

func TestCachedReaderWithinTTLHitsCache(t *testing.T) {
	src := newCountingSource()
	c := NewCachedReader(src)
	if k, err := c.Key(context.Background(), "ws", "openai"); err != nil || k != "key-openai" {
		t.Fatalf("first key: %q %v", k, err)
	}
	if k, _ := c.Key(context.Background(), "ws", "openai"); k != "key-openai" {
		t.Fatal("cached key changed")
	}
	if src.mu["ws/openai"] != 1 {
		t.Errorf("cache miss within TTL: %d calls", src.mu["ws/openai"])
	}
}

func TestCachedReaderExpiresAfterTTL(t *testing.T) {
	src := newCountingSource()
	c := NewCachedReader(src)
	t0 := time.Now()
	c.SetClock(func() time.Time { return t0 })
	_, _ = c.Key(context.Background(), "ws", "openai")
	c.SetClock(func() time.Time { return t0.Add(6 * time.Minute) })
	if _, err := c.Key(context.Background(), "ws", "openai"); err != nil {
		t.Fatal(err)
	}
	if src.mu["ws/openai"] != 2 {
		t.Errorf("expired entry not refreshed: %d calls", src.mu["ws/openai"])
	}
}

func TestCachedReaderIsolatesWorkspaceAndProvider(t *testing.T) {
	src := newCountingSource()
	c := NewCachedReader(src)
	_, _ = c.Key(context.Background(), "ws1", "openai")
	_, _ = c.Key(context.Background(), "ws2", "openai")
	_, _ = c.Key(context.Background(), "ws1", "anthropic")
	for _, k := range []string{"ws1/openai", "ws2/openai", "ws1/anthropic"} {
		if src.mu[k] != 1 {
			t.Errorf("cache key collision at %s: %d calls", k, src.mu[k])
		}
	}
}

func TestCachedReaderDoesNotCacheErrors(t *testing.T) {
	src := newCountingSource()
	src.errFor["openai"] = true
	c := NewCachedReader(src)
	if _, err := c.Key(context.Background(), "ws", "openai"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("want unavailable, got %v", err)
	}
	delete(src.errFor, "openai")
	if k, err := c.Key(context.Background(), "ws", "openai"); err != nil || k != "key-openai" {
		t.Errorf("error must not poison the cache: %q %v", k, err)
	}
}
