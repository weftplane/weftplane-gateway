package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/vault"
)

type staticKeys struct{ keys map[string]string }

func (s staticKeys) Key(_ context.Context, ws, provider string) (string, error) {
	if k, ok := s.keys[ws+"/"+provider]; ok {
		return k, nil
	}
	return "", vault.ErrAbsent
}

type failingKeys struct{ err error }

func (f failingKeys) Key(context.Context, string, string) (string, error) { return "", f.err }

type memSink struct {
	recs []metering.Record
}

func (m *memSink) Send(_ context.Context, batch []metering.Record) error {
	m.recs = append(m.recs, batch...)
	return nil
}

type harness struct {
	proxy    *Proxy
	met      *metering.Emitter
	sink     *memSink
	upstream *httptest.Server
	hits     *atomic.Int32
	digest   string
}

func newHarness(t *testing.T, tools map[string][]string, extraTargets ...policy.MCPTarget) *harness {
	t.Helper()
	hits := &atomic.Int32{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("X-Upstream-Path", r.URL.Path)
		w.Header().Set("X-Upstream-Auth", r.Header.Get("Authorization"))
		_, _ = w.Write(append([]byte(`{"ok":true,"echo":`), body...))
	}))
	t.Cleanup(upstream.Close)

	targets := append([]policy.MCPTarget{{
		Workspace: "ws", Name: "srv", Digest: "sha256:d",
		URL: upstream.URL, InCluster: true,
	}}, extraTargets...)

	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: "sha256:rel",
		MCPEgress:     policy.MCPEgress{Allowlist: targets, Tools: tools},
	}
	sink := &memSink{}
	met := metering.New(sink, metering.Options{BatchSize: 1})
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return doc, nil
	}))
	proxy := New(Deps{
		Policies: pol,
		Keys:     staticKeys{keys: map[string]string{"ws/mcp-srv": "up-key"}},
		Meter:    met,
	})
	return &harness{proxy: proxy, met: met, sink: sink, upstream: upstream, hits: hits, digest: "sha256:rel"}
}

func (h *harness) req() *Request {
	return &Request{
		RequestID: "r1", WorkspaceID: "ws", LeaseID: "l1",
		Release:   metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: h.digest},
		Workspace: "ws", Name: "srv", Digest: "sha256:d",
		Method: http.MethodPost, Path: "messages", Body: []byte(`{"jsonrpc":"2.0"}`),
	}
}

func TestDefaultDenyWithoutPin(t *testing.T) {
	h := newHarness(t, nil)
	r := h.req()
	r.Name = "other"
	if _, err := h.proxy.Do(context.Background(), r); err != ErrDenied {
		t.Errorf("unknown server must deny, got %v", err)
	}
	r = h.req()
	r.Digest = "sha256:old"
	if _, err := h.proxy.Do(context.Background(), r); err != ErrDenied {
		t.Errorf("stale digest pin must deny, got %v", err)
	}
}

func TestPinMatchProxiesVerbatim(t *testing.T) {
	h := newHarness(t, nil)
	resp, err := h.proxy.Do(context.Background(), h.req())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != `{"ok":true,"echo":{"jsonrpc":"2.0"}` {
		t.Errorf("proxied response wrong: %d %q", resp.StatusCode, body)
	}
	if got := resp.Header.Get("X-Upstream-Path"); got != "/messages" {
		t.Errorf("upstream path = %q", got)
	}
}

func TestToolAllowlistEnforced(t *testing.T) {
	h := newHarness(t, map[string][]string{"srv": {"read_file"}})

	denied := h.req()
	denied.Body = []byte(`{"method":"tools/call","params":{"name":"rm_rf"}}`)
	if _, err := h.proxy.Do(context.Background(), denied); err != ErrToolDenied {
		t.Errorf("unlisted tool must deny, got %v", err)
	}

	allowed := h.req()
	allowed.Body = []byte(`{"method":"tools/call","params":{"name":"read_file"}}`)
	if _, err := h.proxy.Do(context.Background(), allowed); err != nil {
		t.Errorf("listed tool must pass: %v", err)
	}

	// Servers without a tools entry allow all tools (§5.6).
	h2 := newHarness(t, nil)
	if _, err := h2.proxy.Do(context.Background(), h2.req()); err != nil {
		t.Errorf("no tools entry must allow: %v", err)
	}
}

func TestNonInClusterHTTPSOnly(t *testing.T) {
	h := newHarness(t, nil, policy.MCPTarget{
		Workspace: "ws", Name: "remote", Digest: "sha256:r",
		URL: "http://remote.example/v1", InCluster: false,
	})
	r := h.req()
	r.Name, r.Digest = "remote", "sha256:r"
	if _, err := h.proxy.Do(context.Background(), r); err == nil || !isBadTarget(err) {
		t.Errorf("plain-http remote upstream must refuse, got %v", err)
	}
}

func isBadTarget(err error) bool { return errors.Is(err, ErrBadTarget) }

func TestUpstreamCredentialInjected(t *testing.T) {
	h := newHarness(t, nil)
	resp, err := h.proxy.Do(context.Background(), h.req())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Upstream-Auth"); got != "Bearer up-key" {
		t.Errorf("upstream auth = %q, want gateway-resolved credential", got)
	}
}

func TestAbsentCredentialAllowsUnauthenticatedUpstream(t *testing.T) {
	h := newHarness(t, nil)
	h.proxy.deps.Keys = staticKeys{keys: map[string]string{}}
	resp, err := h.proxy.Do(context.Background(), h.req())
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Upstream-Auth"); got != "" {
		t.Errorf("upstream auth = %q, want empty for absent credential", got)
	}
}

func TestCredentialResolutionFailureIsUpstreamUnavailable(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"transient", errors.New("secret store timeout")},
		{"unavailable", vault.ErrUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, nil)
			h.proxy.deps.Keys = failingKeys{err: tc.err}
			if _, err := h.proxy.Do(context.Background(), h.req()); !errors.Is(err, ErrUpstream) {
				t.Fatalf("credential failure = %v, want ErrUpstream", err)
			}
			if h.hits.Load() != 0 {
				t.Errorf("upstream dialed %d times after credential failure", h.hits.Load())
			}
		})
	}
}

func TestMCPMetered(t *testing.T) {
	h := newHarness(t, nil)
	if _, err := h.proxy.Do(context.Background(), h.req()); err != nil {
		t.Fatal(err)
	}
	if err := h.met.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.sink.recs) != 1 {
		t.Fatalf("records = %d, want 1", len(h.sink.recs))
	}
	rec := h.sink.recs[0]
	if rec.Class != metering.ClassMCP || rec.Model != "srv" || rec.Release.Name != "rel" {
		t.Errorf("record = class %s model %s release %+v", rec.Class, rec.Model, rec.Release)
	}
	if rec.UsageSchemaVersion != metering.UsageSchemaVersion {
		t.Errorf("schema version not stamped: %d", rec.UsageSchemaVersion)
	}
}

// Guard against accidental body interpretation: the proxy must forward
// the body byte-identical (verbatim rule, §5.6).
func TestBodyForwardedVerbatim(t *testing.T) {
	var seen atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen.Store(string(b))
		_, _ = w.Write([]byte("{}"))
	}))
	defer upstream.Close()

	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: "sha256:rel",
		MCPEgress:     policy.MCPEgress{Allowlist: []policy.MCPTarget{{Workspace: "ws", Name: "srv", Digest: "sha256:d", URL: upstream.URL, InCluster: true}}},
	}
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return doc, nil }))
	p := New(Deps{Policies: pol})

	body := []byte(`{"weird":"","nested":{"x":1}}  `)
	var probe map[string]any
	if err := json.Unmarshal(body, &probe); err != nil {
		t.Fatalf("test body itself is invalid JSON: %v (%q)", err, body)
	}
	_ = probe
	r := &Request{
		Release:   metering.ReleaseRef{Digest: "sha256:rel"},
		Workspace: "ws", Name: "srv", Digest: "sha256:d",
		Method: http.MethodPost, Body: body,
	}
	if _, err := p.Do(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	if seen.Load().(string) != string(body) {
		t.Errorf("body mutated in transit: %q", seen.Load())
	}
}
