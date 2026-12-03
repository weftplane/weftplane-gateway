package router

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
)

// TestStreamingOverRealAdapterDial drives the full dial path through a
// real adapter against a live SSE endpoint whose final chunks are
// delayed past the dial's return. Regression: the attempt context is
// bound to the stream's lifetime (adapter.cancelOnClose) — cancelling at
// dial return fails every body read, which previously also re-triggered
// failover and released the reservation unbilled (meter==bill hole).
func TestStreamingOverRealAdapterDial(t *testing.T) {
	sse := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		fmt.Fprint(w, "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n")
		fl.Flush()
		// The delay guarantees the read happens after dialOnce returned;
		// under the premature-cancel bug even the first chunk errors.
		time.Sleep(150 * time.Millisecond)
		fmt.Fprint(w, "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{}}],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":3}}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
		fl.Flush()
	}))
	t.Cleanup(sse.Close)

	reg := adapter.NewRegistry(adapter.RegistryConfig{
		BaseURLs:   map[string]string{adapter.ProviderOpenAI: sse.URL},
		HTTPClient: sse.Client(),
	})
	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: "sha256:stream",
		Routing:       policy.Routing{Mode: "gateway", Primary: &policy.Candidate{Provider: adapter.ProviderOpenAI, Model: "gpt-test"}},
		Budget:        policy.Budget{PerRunMaxTokens: 1_000_000, PerDayTokens: 1_000_000},
	}
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return doc, nil }))
	rt := New(Deps{
		Registry: reg,
		Policies: pol,
		Budgets:  budget.NewEngine(budget.NoopStore{}),
		Keys:     &staticKeys{},
	})

	sink := &testSink{}
	out, err := rt.Route(context.Background(), &Request{
		RequestID: "r-stream", ReleaseRef: "c/ns/rel", ReleaseDigest: "sha256:stream",
		WorkspaceID: "ws", LeaseID: "l1",
		Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: "sha256:stream"},
		Infer: &adapter.NeutralRequest{
			Model: "gpt-test", MaxTokens: 100, Stream: true,
			Messages: []adapter.Message{{Role: adapter.RoleUser, Text: "hi"}},
		},
	}, sink)
	if err != nil {
		t.Fatalf("route: %v", err)
	}
	if len(sink.chunks) != 3 {
		t.Errorf("chunks delivered = %d (%v), want 3 — the delayed chunk must arrive", len(sink.chunks), sink.chunks)
	}
	if out.Usage.TokensIn != 7 || out.Usage.TokensOut != 3 {
		t.Errorf("usage = %d/%d, want 7/3 — the final-chunk block must be parsed", out.Usage.TokensIn, out.Usage.TokensOut)
	}
	if out.Usage.Source != adapter.UsageProviderReported {
		t.Errorf("usage source = %q, want provider-reported", out.Usage.Source)
	}
}
