package policy

import (
	"context"
	"errors"
	"testing"
	"time"
)

func digestDoc(d string) *Document {
	return &Document{
		Schema:        SchemaVersion,
		ReleaseDigest: d,
		Constraints:   Constraints{ModelAllowlist: []string{"claude-sonnet-5-5"}},
		Budget:        Budget{PerRunMaxTokens: 200_000, PerDayTokens: 5_000_000},
		A2A:           A2A{MaxHops: 2},
	}
}

type fakeFetcher struct {
	docs  map[string]*Document
	err   error
	calls int
}

func (f *fakeFetcher) Fetch(_ context.Context, digest string) (*Document, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	doc, ok := f.docs[digest]
	if !ok {
		return nil, errors.New("no such digest")
	}
	return doc, nil
}

func TestCacheServesFresh(t *testing.T) {
	f := &fakeFetcher{docs: map[string]*Document{"sha256:a": digestDoc("sha256:a")}}
	c := NewCache(f)
	for i := 0; i < 3; i++ {
		doc, err := c.Get(context.Background(), "sha256:a")
		if err != nil || doc == nil {
			t.Fatalf("get %d: %v", i, err)
		}
	}
	if f.calls != 1 {
		t.Errorf("hot path fetched %d times, want 1", f.calls)
	}
}

func TestCacheStaleRepullThenFailClosed(t *testing.T) {
	f := &fakeFetcher{docs: map[string]*Document{"sha256:a": digestDoc("sha256:a")}}
	c := NewCache(f)
	if _, err := c.Get(context.Background(), "sha256:a"); err != nil {
		t.Fatal(err)
	}
	// Age the copy past the bound: re-pull succeeds and renews.
	t0 := time.Now()
	c.SetClock(func() time.Time { return t0.Add(MaxStaleness + time.Second) })
	if _, err := c.Get(context.Background(), "sha256:a"); err != nil {
		t.Fatalf("re-pull: %v", err)
	}
	if f.calls != 2 {
		t.Fatalf("stale copy did not re-pull: calls=%d", f.calls)
	}
	// Now the fetcher fails while the copy is stale again: fail closed.
	f.err = errors.New("gate down")
	c.SetClock(func() time.Time { return t0.Add(2*MaxStaleness + 2*time.Second) })
	if _, err := c.Get(context.Background(), "sha256:a"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("stale + fetch failure must fail closed, got %v", err)
	}
}

func TestCacheNegativeTTL(t *testing.T) {
	f := &fakeFetcher{docs: map[string]*Document{}}
	c := NewCache(f)
	now := time.Now()
	c.SetClock(func() time.Time { return now })
	if _, err := c.Get(context.Background(), "sha256:unknown"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unknown digest: %v", err)
	}
	if _, err := c.Get(context.Background(), "sha256:unknown"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("negative-cached: %v", err)
	}
	if f.calls != 1 {
		t.Errorf("negative cache re-fetched: %d", f.calls)
	}
	c.SetClock(func() time.Time { return now.Add(NegativeTTL + time.Second) })
	if _, err := c.Get(context.Background(), "sha256:unknown"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("post-TTL: %v", err)
	}
	if f.calls != 2 {
		t.Errorf("expired negative cache did not re-pull: %d", f.calls)
	}
}

func TestCacheRejectsMismatchedDigestDocument(t *testing.T) {
	f := &fakeFetcher{docs: map[string]*Document{"sha256:a": digestDoc("sha256:b")}}
	c := NewCache(f)
	if _, err := c.Get(context.Background(), "sha256:a"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("mismatched document digest must fail closed, got %v", err)
	}
}

func TestCacheWrongSchemaFailsClosed(t *testing.T) {
	d := digestDoc("sha256:a")
	d.Schema = "wfpolicy/v0"
	f := &fakeFetcher{docs: map[string]*Document{"sha256:a": d}}
	c := NewCache(f)
	if _, err := c.Get(context.Background(), "sha256:a"); !errors.Is(err, ErrUnavailable) {
		t.Errorf("wrong schema must fail closed, got %v", err)
	}
}

func TestInvalidateForcesRepull(t *testing.T) {
	f := &fakeFetcher{docs: map[string]*Document{"sha256:a": digestDoc("sha256:a")}}
	c := NewCache(f)
	_, _ = c.Get(context.Background(), "sha256:a")
	c.Invalidate("sha256:a")
	_, _ = c.Get(context.Background(), "sha256:a")
	if f.calls != 2 {
		t.Errorf("invalidate did not force re-pull: %d", f.calls)
	}
}

func TestDefaultDenyHelpers(t *testing.T) {
	d := &Document{Schema: SchemaVersion, ReleaseDigest: "sha256:a"}
	if d.ModelAllowed("anything") {
		t.Error("empty allowlist must deny (S2.9)")
	}
	if !d.ProviderAllowed("openai") {
		t.Error("no residency constraint must allow all providers")
	}
	if _, ok := d.MCPAllowed("ws", "name", "sha256:d"); ok {
		t.Error("empty MCP allowlist must deny (S2.3 default deny)")
	}
	if d.A2APeerAllowed(A2APeer{Workspace: "ws", Release: "r", Digest: "sha256:d"}) {
		t.Error("empty A2A allowlist must deny (S2.3 default deny)")
	}
	if d.MaxHops() != 2 {
		t.Errorf("default maxHops = %d, want 2 (S4.3)", d.MaxHops())
	}
}

func TestMCPToolAllowlist(t *testing.T) {
	d := &Document{Schema: SchemaVersion, MCPEgress: MCPEgress{
		Tools: map[string][]string{"srv": {"read_file"}},
	}}
	if !d.MCPToolAllowed("srv", "read_file") || d.MCPToolAllowed("srv", "rm_rf") {
		t.Error("per-tool allowlist wrong")
	}
	if !d.MCPToolAllowed("other", "anything") {
		t.Error("servers without a tools entry allow all tools")
	}
}
