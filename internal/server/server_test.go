package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/a2a"
	"github.com/weftplane/weftplane-gateway/internal/a2apeers"
	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/exchange"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/mcp"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/router"
)

type fakeStream struct {
	chunks [][]byte
	i      int
}

func (s *fakeStream) Next() ([]byte, error) {
	if s.i < len(s.chunks) {
		c := s.chunks[s.i]
		s.i++
		return c, nil
	}
	return nil, io.EOF
}

func (s *fakeStream) Close() error { return nil }

type fakeAdapter struct {
	name   string
	calls  int
	stream [][]byte
	body   []byte
}

func (f *fakeAdapter) Provider() string { return f.name }
func (f *fakeAdapter) Capabilities() adapter.Capabilities {
	return adapter.Capabilities{Streaming: true}
}
func (f *fakeAdapter) Shape(_ context.Context, _ *adapter.NeutralRequest, _ adapter.ModelRef, _ bool) (*adapter.Request, error) {
	return &adapter.Request{Method: "POST", URL: "https://x.test/v1"}, nil
}
func (f *fakeAdapter) ShapePassthrough(_ context.Context, _, _ string, _ []byte, _ bool) (*adapter.Request, error) {
	return &adapter.Request{Method: "POST", URL: "https://x.test/v1"}, nil
}
func (f *fakeAdapter) ParsePassthrough(body []byte) (*adapter.NeutralRequest, error) {
	var w struct {
		Model     string `json:"model"`
		MaxTokens int    `json:"max_tokens"`
	}
	_ = json.Unmarshal(body, &w)
	return &adapter.NeutralRequest{Model: w.Model, MaxTokens: w.MaxTokens}, nil
}
func (f *fakeAdapter) Dial(_ context.Context, _ *adapter.Request, _ string) (*adapter.Response, error) {
	f.calls++
	if f.name == "fail-a" {
		return &adapter.Response{StatusCode: 500, Body: []byte(`{}`)}, nil
	}
	if f.stream != nil {
		return &adapter.Response{StatusCode: 200, Stream: &fakeStream{chunks: f.stream}}, nil
	}
	if f.body != nil {
		return &adapter.Response{StatusCode: 200, Body: f.body}, nil
	}
	return &adapter.Response{StatusCode: 200, Body: []byte(`{"u_in":10,"u_out":5}`)}, nil
}
func (f *fakeAdapter) ParseUsage(body []byte) (adapter.Usage, bool) {
	var w struct {
		UIn  int64 `json:"u_in"`
		UOut int64 `json:"u_out"`
	}
	if json.Unmarshal(body, &w) != nil || (w.UIn == 0 && w.UOut == 0) {
		return adapter.Usage{}, false
	}
	return adapter.Usage{TokensIn: w.UIn, TokensOut: w.UOut, Source: adapter.UsageProviderReported}, true
}
func (f *fakeAdapter) ParseStreamUsage([]byte) (adapter.Usage, bool) { return adapter.Usage{}, false }
func (f *fakeAdapter) CostBasis(adapter.Usage, adapter.ModelRef, adapter.PriceTable) (adapter.CostBasis, error) {
	return adapter.CostBasis{}, errors.New("none")
}

type staticResolver struct{ lease *Lease }

func (s staticResolver) Resolve(context.Context, string) (*Lease, error) {
	if s.lease == nil {
		return nil, errors.New("no lease")
	}
	return s.lease, nil
}

type tokenResolver struct {
	want  string
	lease *Lease
}

func (r tokenResolver) Resolve(_ context.Context, token string) (*Lease, error) {
	if token != r.want || r.lease == nil {
		return nil, errors.New("unknown lease token")
	}
	return r.lease, nil
}

type memSink struct{ recs []metering.Record }

func (m *memSink) Send(_ context.Context, batch []metering.Record) error {
	m.recs = append(m.recs, batch...)
	return nil
}

type testA2APeers struct{}

func (testA2APeers) Resolve(policy.A2APeer) (string, bool, error) {
	return "", false, errors.New("peer registry is not configured")
}

type fakeA2AValidator struct{}

func (fakeA2AValidator) ValidateOrigin(context.Context, string) (*a2a.Origin, error) {
	return &a2a.Origin{
		ReleaseRef: "c/ns/rel", ReleaseDigest: digest, WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
		Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
	}, nil
}

func testOriginCodec(t *testing.T) *lease.OriginCodec {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	signers, err := lease.LoadKeys(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &lease.OriginCodec{Signer: signers[0], Keys: lease.VerifyKeys(signers)}
}

const digest = "sha256:t"

type staticKeys struct{}

func (staticKeys) Key(context.Context, string, string) (string, error) { return "k", nil }

type harnessT struct {
	srv *Server
	ad  *fakeAdapter
	met *metering.Emitter
}

func harness(t *testing.T, primary string) harnessT {
	t.Helper()
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	ok := &fakeAdapter{name: "ok-a"}
	bad := &fakeAdapter{name: "fail-a"}
	str := &fakeAdapter{name: "stream-a", stream: [][]byte{[]byte(`{"delta":"x"}`), []byte(`{"u_in":10,"u_out":5}`)}}
	for _, a := range []adapter.Adapter{ok, bad, str} {
		reg.Register(a)
	}

	sink := &memSink{}
	met := metering.New(sink, metering.Options{BatchSize: 1})

	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Routing: policy.Routing{
			Mode:    "gateway",
			Primary: &policy.Candidate{Provider: primary, Model: "m-a"},
		},
		Constraints: policy.Constraints{ModelAllowlist: []string{"m-a"}},
		Budget:      policy.Budget{PerRunMaxTokens: 1_000_000, PerDayTokens: 1_000_000},
	}
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return doc, nil }))
	rt := router.New(router.Deps{
		Registry: reg, Policies: pol,
		Budgets: budget.NewEngine(budget.NoopStore{}),
		Keys:    staticKeys{},
		Meter:   met,
	})
	rt.SetSleeper(func(_ context.Context, _ time.Duration) bool { return true })

	lease := &Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: digest,
		WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
		Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
		Audiences: []string{
			lease.AudiencePrefix + "model",
			lease.AudiencePrefix + "mcp",
			lease.AudiencePrefix + "a2a",
		},
	}
	srv := New(Config{
		Router:   rt,
		MCP:      mcp.New(mcp.Deps{Policies: pol, Meter: met}),
		A2A:      a2a.New(a2a.Deps{Policies: pol, Validator: fakeA2AValidator{}, Meter: met, Origins: testOriginCodec(t)}),
		A2APeers: testA2APeers{},
		Resolver: staticResolver{lease},
	})
	return harnessT{srv: srv, ad: ok, met: met}
}

func TestDenyByDefaultWithoutResolver(t *testing.T) {
	srv := New(Config{})
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(`{}`)))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", w.Code)
	}
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"lease-invalid") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
}

func TestMissingTokenDenied(t *testing.T) {
	h := harness(t, "ok-a")
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(`{}`))
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("code = %d, want 401", w.Code)
	}
}

func TestInferHappyPath(t *testing.T) {
	h := harness(t, "ok-a")
	body := `{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":10}`
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer token-1")
	req.Header.Set("X-Request-Id", "corr-1")
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
	if w.Body.String() != `{"u_in":10,"u_out":5}` {
		t.Errorf("body = %s", w.Body.String())
	}
	if w.Header().Get("X-Request-Id") != "corr-1" {
		t.Errorf("request id not echoed: %q", w.Header().Get("X-Request-Id"))
	}
	if h.ad.calls != 1 {
		t.Errorf("adapter calls = %d", h.ad.calls)
	}
	if err := h.met.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestInferUnknownFieldRejected(t *testing.T) {
	h := harness(t, "ok-a")
	body := `{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":10,"seed":4}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer t")
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "not part of the infer surface") {
		t.Errorf("detail missing: %s", w.Body.String())
	}
	if w.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("content type = %s", w.Header().Get("Content-Type"))
	}
}

func TestBudgetDenialProblemCarriesDetails(t *testing.T) {
	h := harness(t, "ok-a")
	body := `{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":2000000}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer t")
	h.srv.ServeHTTP(w, req)

	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
	var pb problem
	if err := json.Unmarshal(w.Body.Bytes(), &pb); err != nil {
		t.Fatal(err)
	}
	if pb.Type != ProblemTypePrefix+"budget-exceeded" || pb.Details["scope"] != "release/c/ns/rel" {
		t.Errorf("problem = %+v", pb)
	}
	if pb.Details["resetAt"] == nil || pb.RequestID == "" {
		t.Errorf("denial details incomplete: %+v", pb)
	}
}

func TestProviderFailureSanitizedProblem(t *testing.T) {
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	bad := &fakeAdapter{name: "fail-a"}
	reg.Register(bad)
	met := metering.New(&memSink{}, metering.Options{BatchSize: 1})
	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Routing:       policy.Routing{Primary: &policy.Candidate{Provider: "fail-a", Model: "m-a"}},
		Budget:        policy.Budget{PerRunMaxTokens: 1_000_000},
	}
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return doc, nil }))
	rt := router.New(router.Deps{Registry: reg, Policies: pol, Budgets: budget.NewEngine(budget.NoopStore{}), Keys: staticKeys{}, Meter: met})
	rt.SetSleeper(func(_ context.Context, _ time.Duration) bool { return true })

	lease := &Lease{ReleaseRef: "c/ns/rel", ReleaseDigest: digest, WorkspaceID: "ws", Release: metering.ReleaseRef{Digest: digest},
		Audiences: []string{lease.AudiencePrefix + "model", lease.AudiencePrefix + "mcp", lease.AudiencePrefix + "a2a"}}
	srv := New(Config{Router: rt, Resolver: staticResolver{lease}})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(`{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":10}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusBadGateway {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
	// The provider body must never leak raw (§5.2 sanitized summary).
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"provider-unavailable") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
}

func TestMCPUnknownServerDenied(t *testing.T) {
	h := harness(t, "ok-a")
	req := httptest.NewRequest(http.MethodPost, "/v1/mcp/ws/other/sha256:d/messages", strings.NewReader(`{"jsonrpc":"2.0"}`))
	req.Header.Set("Authorization", "Bearer t")
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "mcp-not-allowed") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
}

func TestMCPWorkspaceMismatchDenied(t *testing.T) {
	h := harness(t, "ok-a")
	req := httptest.NewRequest(http.MethodPost, "/v1/mcp/other/srv/sha256:d/messages", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403", w.Code)
	}
}

func TestA2APeerDenialIsExplicit(t *testing.T) {
	h := harness(t, "ok-a")
	req := httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("code = %d, want 403 (peer not allowlisted)", w.Code)
	}
	if !strings.Contains(w.Body.String(), "a2a-peer-not-allowed") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
}

func TestStreamingInferFramesSSE(t *testing.T) {
	h := harness(t, "stream-a")
	body := `{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":10,"stream":true}`
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer t")
	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("content type = %s", ct)
	}
	if !strings.HasPrefix(w.Body.String(), "data: ") {
		t.Errorf("SSE framing missing: %q", w.Body.String())
	}
	if strings.Count(w.Body.String(), "data: ") != 2 {
		t.Errorf("chunks not all framed: %q", w.Body.String())
	}
}

// contract-suite completeness (§8.9).

// docHarness builds a server over a caller-supplied policy document so
// contract tests can exercise MCP/A2A allowlists and lease scopes.
func docHarness(t *testing.T, doc *policy.Document, scopes []budget.ScopeCap, wire func(cfg *Config, pol *policy.Cache, met *metering.Emitter)) *Server {
	t.Helper()
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	reg.Register(&fakeAdapter{name: "ok-a"})
	met := metering.New(&memSink{}, metering.Options{BatchSize: 1})
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return doc, nil }))
	rt := router.New(router.Deps{
		Registry: reg, Policies: pol,
		Budgets: budget.NewEngine(budget.NoopStore{}),
		Keys:    staticKeys{},
		Meter:   met,
	})
	rt.SetSleeper(func(_ context.Context, _ time.Duration) bool { return true })
	lease := &Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: digest,
		WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
		Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
		Scopes:  scopes,
		Audiences: []string{
			lease.AudiencePrefix + "model",
			lease.AudiencePrefix + "mcp",
			lease.AudiencePrefix + "a2a",
		},
	}
	cfg := Config{Router: rt, Resolver: staticResolver{lease}}
	wire(&cfg, pol, met)
	return New(cfg)
}

func TestInferAcceptsFullContractShape(t *testing.T) {
	h := harness(t, "ok-a")
	body := `{"model":"m-a","system":"s","messages":[{"role":"user","content":"hi"}],"tools":[{"name":"f","description":"d","inputSchema":{"type":"object"}}],"maxTokens":10,"temperature":0.2,"topP":0.5,"stop":["."],"metadata":{"labels":{"k":"v"}}}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer t")
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
}

func TestInferRejectsLegacySnakeCase(t *testing.T) {
	h := harness(t, "ok-a")
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(`{"model":"m-a","messages":[{"role":"user","content":"hi"}],"max_tokens":10}`))
	req.Header.Set("Authorization", "Bearer t")
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400 (snake_case is not the infer surface)", w.Code)
	}
}

func TestAuthnSurfacesNotImplemented(t *testing.T) {
	h := harness(t, "ok-a")
	// With no lease keyset: exchange and JWKS stay not-implemented, and
	// leases/self denies at the resolver (deny-by-default, §5.1).
	for _, tc := range []struct {
		method, path string
		code         int
		problem      string
	}{
		{http.MethodPost, "/v1/token/exchange", http.StatusNotImplemented, "not-implemented"},
		{http.MethodGet, "/.well-known/jwks.json", http.StatusNotImplemented, "not-implemented"},
		{http.MethodGet, "/v1/leases/self", http.StatusUnauthorized, "lease-invalid"},
	} {
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code {
			t.Errorf("%s %s: code = %d, want %d", tc.method, tc.path, w.Code, tc.code)
		}
		if w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s: content type = %s", tc.method, tc.path, w.Header().Get("Content-Type"))
		}
		if w.Header().Get("X-Request-Id") == "" {
			t.Errorf("%s %s: X-Request-Id missing", tc.method, tc.path)
		}
		if !strings.Contains(w.Body.String(), ProblemTypePrefix+tc.problem) {
			t.Errorf("%s %s: problem type missing: %s", tc.method, tc.path, w.Body.String())
		}
	}
}

func TestPassthroughContract(t *testing.T) {
	h := harness(t, "ok-a")

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/providers/ok-a/v1/chat/completions", strings.NewReader(`{"model":"m-a","stream":false}`))
	req.Header.Set("Authorization", "Bearer t")
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("passthrough happy: code = %d body %s", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Request-Id") == "" {
		t.Errorf("passthrough: X-Request-Id missing")
	}

	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/providers/other-x/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	h.srv.ServeHTTP(w, req)
	if w.Code != http.StatusBadGateway {
		t.Fatalf("unknown provider: code = %d, want 502 (body %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"provider-unavailable") {
		t.Errorf("unknown provider: problem = %s", w.Body.String())
	}

	// A provider failure only surfaces when the failing adapter is the
	// routed candidate: the path provider is otherwise translated
	// (§5.2 cross-shape matrix).
	h2 := harness(t, "fail-a")
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/v1/providers/fail-a/v1/chat/completions", strings.NewReader(`{}`))
	req2.Header.Set("Authorization", "Bearer t")
	h2.srv.ServeHTTP(w2, req2)
	if w2.Code != http.StatusBadGateway {
		t.Fatalf("failing provider: code = %d, want 502 (body %s)", w2.Code, w2.Body.String())
	}
	if !strings.Contains(w2.Body.String(), ProblemTypePrefix+"provider-unavailable") {
		t.Errorf("failing provider: problem = %s", w2.Body.String())
	}
}

func TestMCPForwardHappyPath(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/messages" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	defer upstream.Close()

	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Routing:       policy.Routing{Mode: "gateway", Primary: &policy.Candidate{Provider: "ok-a", Model: "m-a"}},
		MCPEgress: policy.MCPEgress{Allowlist: []policy.MCPTarget{{
			Workspace: "ws", Name: "srv", Digest: digest, URL: upstream.URL, InCluster: true,
		}}},
	}
	srv := docHarness(t, doc, nil, func(cfg *Config, pol *policy.Cache, met *metering.Emitter) {
		cfg.MCP = mcp.New(mcp.Deps{Policies: pol, Meter: met})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/mcp/ws/srv/sha256:t/messages", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list","id":1}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
	if w.Body.String() != `{"jsonrpc":"2.0","id":1,"result":{}}` {
		t.Errorf("body = %s", w.Body.String())
	}
	if w.Header().Get("X-Request-Id") == "" {
		t.Errorf("X-Request-Id missing")
	}
}

type staticPeers struct{ url string }

func (s staticPeers) Resolve(policy.A2APeer) (string, bool, error) { return s.url, true, nil }

func TestA2AForwardHappyPath(t *testing.T) {
	codec := testOriginCodec(t)
	var peerReq *http.Request
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		peerReq = r.Clone(r.Context())
		if got := r.Header.Get(a2a.HopHeader); got != "1" {
			t.Errorf("hop header = %q, want 1", got)
		}
		w.Header().Set(a2a.UsageInHeader, "11")
		w.Header().Set(a2a.UsageOutHeader, "7")
		_, _ = w.Write([]byte(`{"pong":true}`))
	}))
	defer peer.Close()

	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Routing:       policy.Routing{Mode: "gateway", Primary: &policy.Candidate{Provider: "ok-a", Model: "m-a"}},
		A2A:           policy.A2A{Peers: []policy.A2APeer{{Workspace: "ws2", Release: "rel2", Digest: digest}}},
	}
	srv := docHarness(t, doc,
		[]budget.ScopeCap{{Scope: "release/c/ns/rel", Window: budget.WindowRun, Cap: 1_000_000}},
		func(cfg *Config, pol *policy.Cache, met *metering.Emitter) {
			cfg.A2A = a2a.New(a2a.Deps{Policies: pol, Validator: fakeA2AValidator{}, Budgets: budget.NewEngine(budget.NoopStore{}), Meter: met, Origins: codec})
			cfg.A2APeers = staticPeers{url: peer.URL}
		})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	req.Header.Set("X-WFP-Peer-Workspace", "ws2")
	req.Header.Set("X-WFP-Peer-Release", "rel2")
	req.Header.Set("X-WFP-Peer-Digest", digest)
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
	if w.Body.String() != `{"pong":true}` {
		t.Errorf("body = %s", w.Body.String())
	}
	if w.Header().Get(a2a.UsageInHeader) != "11" || w.Header().Get(a2a.UsageOutHeader) != "7" {
		t.Errorf("usage headers not echoed: %v", w.Header())
	}
	if w.Header().Get("X-Request-Id") == "" {
		t.Errorf("X-Request-Id missing")
	}
	if peerReq == nil {
		t.Fatal("peer not dialed")
	}
	if got := peerReq.Header.Get("Authorization"); got != "Bearer t" {
		t.Errorf("peer Authorization = %q, want forwarded lease", got)
	}
	claims, err := codec.Verify(peerReq.Header.Get(a2a.OriginContextHeader))
	if err != nil {
		t.Fatalf("peer origin context invalid: %v", err)
	}
	if claims.OriginLeaseID != "l1" || claims.Hops != 1 {
		t.Errorf("peer origin claims = %+v", claims)
	}
}

func TestA2AInboundOriginContextValidation(t *testing.T) {
	codec := testOriginCodec(t)
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"pong":true}`))
	}))
	defer peer.Close()

	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Routing:       policy.Routing{Mode: "gateway", Primary: &policy.Candidate{Provider: "ok-a", Model: "m-a"}},
		A2A:           policy.A2A{MaxHops: 2, Peers: []policy.A2APeer{{Workspace: "ws2", Release: "rel2", Digest: digest}}},
	}
	srv := docHarness(t, doc,
		[]budget.ScopeCap{{Scope: "release/c/ns/rel", Window: budget.WindowRun, Cap: 1_000_000}},
		func(cfg *Config, pol *policy.Cache, met *metering.Emitter) {
			cfg.A2A = a2a.New(a2a.Deps{Policies: pol, Validator: fakeA2AValidator{}, Budgets: budget.NewEngine(budget.NoopStore{}), Meter: met, Origins: codec})
			cfg.A2APeers = staticPeers{url: peer.URL}
		})

	ctxToken, err := codec.Mint(lease.OriginClaims{
		OriginLeaseID: "l1", ReleaseRef: "c/ns/rel", ReleaseDigest: digest,
		WorkspaceID: "ws", ProjectID: "pj", Hops: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	req.Header.Set(a2a.OriginContextHeader, ctxToken)
	req.Header.Set(a2a.OriginDigestHeader, digest)
	req.Header.Set(a2a.OriginLeaseHeader, "l1")
	req.Header.Set(a2a.HopHeader, "1")
	req.Header.Set("X-WFP-Peer-Workspace", "ws2")
	req.Header.Set("X-WFP-Peer-Release", "rel2")
	req.Header.Set("X-WFP-Peer-Digest", digest)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("valid inbound context = %d %s", w.Code, w.Body.String())
	}

	// A header claiming another origin than the resolved lease is 401.
	req = httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	req.Header.Set(a2a.OriginContextHeader, ctxToken)
	req.Header.Set(a2a.OriginDigestHeader, digest)
	req.Header.Set(a2a.OriginLeaseHeader, "other-lease")
	req.Header.Set(a2a.HopHeader, "1")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("mismatched origin headers = %d %s, want 401", w.Code, w.Body.String())
	}

	// Hop header mismatching the signed context is 401.
	req = httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	req.Header.Set(a2a.OriginContextHeader, ctxToken)
	req.Header.Set(a2a.OriginDigestHeader, digest)
	req.Header.Set(a2a.OriginLeaseHeader, "l1")
	req.Header.Set(a2a.HopHeader, "0")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("signed hop mismatch = %d %s, want 401", w.Code, w.Body.String())
	}
}

func TestA2AForwardedHopAuthenticatesAtPeerGateway(t *testing.T) {
	codec := testOriginCodec(t)
	const originToken = "origin-lease-token"
	peerLease := &Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: digest, WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
		Release:   metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
		Audiences: []string{lease.AudiencePrefix + "a2a"},
	}
	// The peer policy is unavailable: reaching 429 policy-unavailable proves
	// requireLease accepted the forwarded origin bearer and Forward verified
	// the signed context against the resolved lease (failures are 401).
	peerPol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return nil, errors.New("gate down")
	}))
	peerSrv := New(Config{
		A2A: a2a.New(a2a.Deps{
			Policies: peerPol, Validator: fakeA2AValidator{},
			Budgets: budget.NewEngine(budget.NoopStore{}),
			Meter:   metering.New(&memSink{}, metering.Options{BatchSize: 1}),
			Origins: codec,
		}),
		A2APeers: staticPeers{url: "http://unused.invalid/v1/a2a"},
		Resolver: tokenResolver{want: originToken, lease: peerLease},
	})
	peer := httptest.NewServer(peerSrv)
	defer peer.Close()

	originDoc := &policy.Document{
		Schema: policy.SchemaVersion, ReleaseDigest: digest,
		Budget: policy.Budget{PerRunMaxTokens: 1_000_000},
		A2A:    policy.A2A{Peers: []policy.A2APeer{{Workspace: "ws2", Release: "rel2", Digest: digest}}},
	}
	originPol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return originDoc, nil }))
	originSrv := New(Config{
		A2A: a2a.New(a2a.Deps{
			Policies: originPol, Validator: fakeA2AValidator{},
			Budgets: budget.NewEngine(budget.NoopStore{}),
			Meter:   metering.New(&memSink{}, metering.Options{BatchSize: 1}),
			Origins: codec,
		}),
		A2APeers: staticPeers{url: peer.URL + "/v1/a2a"},
		Resolver: staticResolver{lease: &Lease{
			ReleaseRef: "c/ns/rel", ReleaseDigest: digest, WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
			Release:   metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
			Audiences: []string{lease.AudiencePrefix + "a2a"},
		}},
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer "+originToken)
	req.Header.Set("X-WFP-Peer-Workspace", "ws2")
	req.Header.Set("X-WFP-Peer-Release", "rel2")
	req.Header.Set("X-WFP-Peer-Digest", digest)
	originSrv.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "policy-unavailable") {
		t.Fatalf("peer handoff = %d %s, want 429 policy-unavailable after auth/origin validation", w.Code, w.Body.String())
	}
}

func TestA2ATwoGatewayHopReResolvesPeerIdentity(t *testing.T) {
	codec := testOriginCodec(t)
	const originToken = "origin-lease-token"
	origin := &Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: digest, WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
		Release:   metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
		Scopes:    []budget.ScopeCap{{Scope: "release/c/ns/rel", Window: budget.WindowRun, Cap: 1_000_000}},
		Audiences: []string{lease.AudiencePrefix + "a2a"},
	}
	peer := policy.A2APeer{Workspace: "ws2", Release: "rel2", Digest: "sha256:peer"}
	other := policy.A2APeer{Workspace: "ws3", Release: "rel3", Digest: "sha256:other"}
	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Budget:        policy.Budget{PerRunMaxTokens: 1_000_000},
		A2A:           policy.A2A{MaxHops: 2, Peers: []policy.A2APeer{peer, other}},
	}
	policyFor := func() *policy.Cache {
		return policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
			return doc, nil
		}))
	}

	type captured struct {
		path   string
		header http.Header
	}
	var mu sync.Mutex
	var atB, atAgent []captured
	capture := func(r *http.Request) captured {
		return captured{path: r.URL.Path, header: r.Header.Clone()}
	}

	agentEndpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		atAgent = append(atAgent, capture(r))
		mu.Unlock()
		w.Header().Set(a2a.UsageInHeader, "100")
		w.Header().Set(a2a.UsageOutHeader, "50")
		_, _ = w.Write([]byte(`{"agent":"ok"}`))
	}))
	defer agentEndpoint.Close()

	bPeers, err := a2apeers.New([]a2apeers.Entry{{
		Workspace: peer.Workspace, Release: peer.Release, Digest: peer.Digest,
		URL: agentEndpoint.URL, InCluster: true,
	}})
	if err != nil {
		t.Fatalf("B peer registry: %v", err)
	}
	bSrv := New(Config{
		A2A: a2a.New(a2a.Deps{
			Policies: policyFor(), Validator: fakeA2AValidator{},
			Budgets: budget.NewEngine(budget.NoopStore{}),
			Meter:   metering.New(&memSink{}, metering.Options{BatchSize: 1}),
			Origins: codec,
		}),
		A2APeers: bPeers,
		Resolver: tokenResolver{want: originToken, lease: origin},
	})
	gatewayB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		atB = append(atB, capture(r))
		mu.Unlock()
		bSrv.ServeHTTP(w, r)
	}))
	defer gatewayB.Close()

	aPeers, err := a2apeers.New([]a2apeers.Entry{
		{Workspace: peer.Workspace, Release: peer.Release, Digest: peer.Digest, URL: gatewayB.URL, InCluster: true},
		{Workspace: other.Workspace, Release: other.Release, Digest: other.Digest, URL: gatewayB.URL, InCluster: true},
	})
	if err != nil {
		t.Fatalf("A peer registry: %v", err)
	}
	gatewayA := New(Config{
		A2A: a2a.New(a2a.Deps{
			Policies: policyFor(), Validator: fakeA2AValidator{},
			Budgets: budget.NewEngine(budget.NoopStore{}),
			Meter:   metering.New(&memSink{}, metering.Options{BatchSize: 1}),
			Origins: codec,
		}),
		A2APeers: aPeers,
		Resolver: staticResolver{lease: origin},
	})
	send := func(p policy.A2APeer) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{"task":"go"}`))
		req.Header.Set("Authorization", "Bearer "+originToken)
		req.Header.Set(a2a.PeerWorkspaceHeader, p.Workspace)
		req.Header.Set(a2a.PeerReleaseHeader, p.Release)
		req.Header.Set(a2a.PeerDigestHeader, p.Digest)
		w := httptest.NewRecorder()
		gatewayA.ServeHTTP(w, req)
		return w
	}
	assertPeer := func(t *testing.T, h http.Header, want policy.A2APeer) {
		t.Helper()
		if got := h.Get(a2a.PeerWorkspaceHeader); got != want.Workspace {
			t.Errorf("peer workspace header = %q, want %q", got, want.Workspace)
		}
		if got := h.Get(a2a.PeerReleaseHeader); got != want.Release {
			t.Errorf("peer release header = %q, want %q", got, want.Release)
		}
		if got := h.Get(a2a.PeerDigestHeader); got != want.Digest {
			t.Errorf("peer digest header = %q, want %q", got, want.Digest)
		}
	}

	w := send(peer)
	if w.Code != http.StatusOK || w.Body.String() != `{"agent":"ok"}` {
		t.Fatalf("two-gateway hop = %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get(a2a.UsageInHeader) != "100" || w.Header().Get(a2a.UsageOutHeader) != "50" {
		t.Errorf("usage headers not propagated: %v", w.Header())
	}

	mu.Lock()
	bReqs := append([]captured(nil), atB...)
	agentReqs := append([]captured(nil), atAgent...)
	mu.Unlock()
	if len(bReqs) != 1 {
		t.Fatalf("gateway B requests = %d, want 1", len(bReqs))
	}
	if bReqs[0].path != "/v1/a2a" {
		t.Errorf("gateway B path = %q, want /v1/a2a", bReqs[0].path)
	}
	if got := bReqs[0].header.Get("Authorization"); got != "Bearer "+originToken {
		t.Errorf("gateway B Authorization = %q, want forwarded origin bearer", got)
	}
	if got := bReqs[0].header.Get(a2a.HopHeader); got != "1" {
		t.Errorf("gateway B hop = %q, want 1", got)
	}
	if got := bReqs[0].header.Get(a2a.OriginDigestHeader); got != digest {
		t.Errorf("gateway B origin digest = %q", got)
	}
	if got := bReqs[0].header.Get(a2a.OriginLeaseHeader); got != "l1" {
		t.Errorf("gateway B origin lease = %q", got)
	}
	assertPeer(t, bReqs[0].header, peer)
	hopOne, err := codec.Verify(bReqs[0].header.Get(a2a.OriginContextHeader))
	if err != nil {
		t.Fatalf("gateway B origin context invalid: %v", err)
	}
	if hopOne.Hops != 1 || hopOne.OriginLeaseID != "l1" || hopOne.ReleaseDigest != digest {
		t.Errorf("gateway B origin claims = %+v", hopOne)
	}

	if len(agentReqs) != 1 {
		t.Fatalf("downstream agent requests = %d, want 1", len(agentReqs))
	}
	if agentReqs[0].path != "/v1/a2a" {
		t.Errorf("downstream path = %q, want /v1/a2a", agentReqs[0].path)
	}
	if got := agentReqs[0].header.Get(a2a.HopHeader); got != "2" {
		t.Errorf("downstream hop = %q, want 2", got)
	}
	if got := agentReqs[0].header.Get("Authorization"); got != "Bearer "+originToken {
		t.Errorf("downstream Authorization = %q, want forwarded origin bearer", got)
	}
	assertPeer(t, agentReqs[0].header, peer)
	hopTwo, err := codec.Verify(agentReqs[0].header.Get(a2a.OriginContextHeader))
	if err != nil {
		t.Fatalf("downstream origin context invalid: %v", err)
	}
	if hopTwo.Hops != 2 || hopTwo.OriginLeaseID != "l1" || hopTwo.ReleaseDigest != digest {
		t.Errorf("downstream origin claims = %+v", hopTwo)
	}

	// The peer is allowlisted by the origin policy and configured in A's
	// registry, so A reaches B; B's own registry is missing it and rejects
	// with 403 before any downstream dial.
	w = send(other)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "a2a-peer-not-allowed") {
		t.Fatalf("unconfigured peer at B = %d %s, want 403 a2a-peer-not-allowed", w.Code, w.Body.String())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(atB) != 2 {
		t.Errorf("gateway B requests after denied peer = %d, want 2", len(atB))
	}
	if len(atAgent) != 1 {
		t.Errorf("downstream requests after denied peer = %d, want 1", len(atAgent))
	}
}

func TestA2APolicyFailureIs429PolicyUnavailable(t *testing.T) {
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return nil, errors.New("gate down")
	}))
	cfg := Config{
		A2A:      a2a.New(a2a.Deps{Policies: pol, Validator: fakeA2AValidator{}, Budgets: budget.NewEngine(budget.NoopStore{}), Origins: testOriginCodec(t)}),
		A2APeers: staticPeers{url: "http://peer.example"},
		Resolver: staticResolver{lease: &Lease{
			ReleaseRef: "c/ns/rel", ReleaseDigest: digest, WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
			Audiences: []string{lease.AudiencePrefix + "a2a"},
		}},
	}
	srv := New(cfg)
	req := httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "policy-unavailable") {
		t.Fatalf("policy failure = %d %s, want 429 policy-unavailable", w.Code, w.Body.String())
	}
}

// TestDocumentedRoutesExist is the route-parity check: every path in
// api/openapi.yaml must be registered on this surface — a documented
// but unroutable path would strand consumers (§8.9). Each path is
// probed with OPTIONS: a registered path answers 405 (method
// mismatch), an undocumented one 404. /healthz and /readyz are
// excluded — they live on the ops listener, not here.
func TestDocumentedRoutesExist(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatalf("read openapi: %v", err)
	}
	var documented []string
	for _, ln := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(ln, "  /") {
			continue
		}
		p := strings.TrimSuffix(strings.TrimSpace(ln), ":")
		if p == "/healthz" || p == "/readyz" {
			continue
		}
		documented = append(documented, p)
	}
	if len(documented) < 5 {
		t.Fatalf("parsed %d openapi paths; the extraction is broken", len(documented))
	}

	h := harness(t, "ok-a")
	for _, docPath := range documented {
		probe := docPath
		for _, seg := range strings.Split(docPath, "/") {
			if strings.HasPrefix(seg, "{") {
				probe = strings.Replace(probe, seg, "x", 1)
			}
		}
		w := httptest.NewRecorder()
		h.srv.ServeHTTP(w, httptest.NewRequest(http.MethodOptions, probe, nil))
		if w.Code == http.StatusNotFound {
			t.Errorf("documented path %s is not registered (probed %s)", docPath, probe)
		}
	}

	w := httptest.NewRecorder()
	h.srv.ServeHTTP(w, httptest.NewRequest(http.MethodOptions, "/v1/not-a-route", nil))
	if w.Code != http.StatusNotFound {
		t.Errorf("bogus route probe = %d, want 404 (the 405 detection depends on it)", w.Code)
	}
}

// audience gates (§5.8: per-surface grant enforcement).

// leaseWith builds a server whose resolver answers with a lease carrying
// exactly the named audiences ("model" | "mcp" | "a2a" — raw names).
func leaseWith(t *testing.T, auds ...string) *Server {
	t.Helper()
	granted := make([]string, len(auds))
	for i, a := range auds {
		granted[i] = lease.AudiencePrefix + a
	}
	return New(Config{Resolver: staticResolver{lease: &Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: digest,
		WorkspaceID: "ws", LeaseID: "l1",
		Audiences: granted,
	}}})
}

func TestAudienceNotGrantedDenied(t *testing.T) {
	// An mcp-scoped token must not drive the model surface.
	srv := leaseWith(t, "mcp")
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(`{"model":"m-a","messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("mcp-only infer: code = %d body %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"audience-not-granted") {
		t.Errorf("mcp-only infer: problem = %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "model-not-allowed") {
		t.Errorf("audience gate must precede policy evaluation: %s", w.Body.String())
	}

	// A model-scoped token must not drive MCP.
	srv = leaseWith(t, "model")
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/mcp/ws/srv/sha256:t/messages", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "audience-not-granted") {
		t.Fatalf("model-only mcp: code = %d body %s", w.Code, w.Body.String())
	}

	// A lease with no audiences at all fails closed on every data route.
	srv = leaseWith(t)
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "audience-not-granted") {
		t.Fatalf("no-audience lease: code = %d body %s", w.Code, w.Body.String())
	}
}

func TestAudienceGatePasses(t *testing.T) {
	// The matching audience reaches the handler: an mcp-scoped lease on
	// the MCP path gets the handler's own verdict (no MCP configured →
	// not-implemented), never the audience denial.
	srv := leaseWith(t, "mcp")
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/mcp/ws/srv/sha256:t/messages", strings.NewReader(`{}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("mcp-only mcp path: code = %d body %s", w.Code, w.Body.String())
	}

	// The unscoped introspection surface stays open to any valid lease.
	srv = leaseWith(t, "a2a")
	w = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/v1/leases/self", nil)
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("a2a-only leases/self: code = %d body %s", w.Code, w.Body.String())
	}
}

// studio data-path grants (§5.10: the studio lease's audience IS the
// grant — the run lease for infer+MCP, the judge lease for infer only).

// studioHarness builds a server whose resolver answers with a studio
// lease carrying the verbatim audience shapes, wired with the routing
// and MCP fixtures so a granted surface reaches its real handler. The
// lease mirrors the mint shape: digest slot "run:{runId}", sa/studio
// release ref, workspace attribution.
func studioHarness(t *testing.T, auds ...string) *Server {
	t.Helper()
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	reg.Register(&fakeAdapter{name: "ok-a"})
	met := metering.New(&memSink{}, metering.Options{BatchSize: 1})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/messages" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`))
	}))
	t.Cleanup(upstream.Close)
	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: "run:8f3ac2",
		Routing:       policy.Routing{Mode: "gateway", Primary: &policy.Candidate{Provider: "ok-a", Model: "m-a"}},
		Constraints:   policy.Constraints{ModelAllowlist: []string{"m-a"}},
		Budget:        policy.Budget{PerRunMaxTokens: 1_000_000, PerDayTokens: 1_000_000},
		MCPEgress: policy.MCPEgress{Allowlist: []policy.MCPTarget{{
			Workspace: "ws", Name: "srv", Digest: digest, URL: upstream.URL, InCluster: true,
		}}},
	}
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return doc, nil }))
	rt := router.New(router.Deps{
		Registry: reg, Policies: pol,
		Budgets: budget.NewEngine(budget.NoopStore{}),
		Keys:    staticKeys{},
		Meter:   met,
	})
	rt.SetSleeper(func(_ context.Context, _ time.Duration) bool { return true })
	return New(Config{
		Router: rt,
		MCP:    mcp.New(mcp.Deps{Policies: pol, Meter: met}),
		Resolver: staticResolver{lease: &Lease{
			ReleaseRef: "c/studio/studio", ReleaseDigest: "run:8f3ac2",
			WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
			Release:   metering.ReleaseRef{Cluster: "c", Namespace: "studio", Name: "studio", Digest: "run:8f3ac2"},
			Audiences: auds,
		}},
	})
}

func inferRequest(srv *Server) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer",
		strings.NewReader(`{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":10}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)
	return w
}

func TestStudioRunLeaseDataPathGrants(t *testing.T) {
	srv := studioHarness(t, "wp:sbx:8f3ac2")

	// infer: granted — the request reaches the router and answers.
	if w := inferRequest(srv); w.Code != http.StatusOK {
		t.Fatalf("run-lease infer: code = %d body %s", w.Code, w.Body.String())
	}

	// MCP proxy: granted — the pinned server answers.
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/mcp/ws/srv/sha256:t/messages",
		strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list","id":1}`))
	req.Header.Set("Authorization", "Bearer t")
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("run-lease mcp: code = %d body %s", w.Code, w.Body.String())
	}

	// Nothing else is granted: a2a and the provider passthrough stay
	// claim-gated for a studio audience.
	for _, tc := range []struct{ name, path, body string }{
		{"a2a", "/v1/a2a", `{}`},
		{"passthrough", "/v1/providers/ok-a/v1/chat/completions", `{"model":"m-a"}`},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer t")
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "audience-not-granted") {
			t.Errorf("run lease %s: code = %d body %s", tc.name, w.Code, w.Body.String())
		}
	}
}

func TestStudioJudgeLeaseDataPathGrants(t *testing.T) {
	srv := studioHarness(t, "wp:studio:01940000-0000-7000-8000-000000000001")

	// infer: granted (the judge path).
	if w := inferRequest(srv); w.Code != http.StatusOK {
		t.Fatalf("judge-lease infer: code = %d body %s", w.Code, w.Body.String())
	}

	// Everything else denied: MCP, a2a, passthrough.
	for _, tc := range []struct{ name, path, body string }{
		{"mcp", "/v1/mcp/ws/srv/sha256:t/messages", `{}`},
		{"a2a", "/v1/a2a", `{}`},
		{"passthrough", "/v1/providers/ok-a/v1/chat/completions", `{"model":"m-a"}`},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer t")
		srv.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "audience-not-granted") {
			t.Errorf("judge lease %s: code = %d body %s", tc.name, w.Code, w.Body.String())
		}
	}
}

func TestStudioGrantDeniesUnclassifiableAudience(t *testing.T) {
	// Fail-closed on anything that is not a validated studio shape: a
	// malformed runId, a malformed workspace UUID, and a prefixed
	// lookalike all deny (a grant must never fire on a raw-name match).
	for _, aud := range []string{
		"wp:sbx:NOT_A_RUN",
		"wp:studio:01940000-0000-7000-8000-00000000000X",
		lease.AudiencePrefix + "wp:sbx:8f3ac2",
	} {
		srv := studioHarness(t, aud)
		if w := inferRequest(srv); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "audience-not-granted") {
			t.Errorf("audience %q infer: code = %d body %s", aud, w.Code, w.Body.String())
		}
	}
}

// exchange rate limit (unauthenticated surface, TokenReview cost).

type stubExchanger struct{}

func (stubExchanger) Exchange(context.Context, string, []string, *exchange.Origin) (*exchange.Result, error) {
	return &exchange.Result{Token: "t"}, nil
}

type captureExchanger struct {
	origin *exchange.Origin
	auds   []string
}

func (c *captureExchanger) Exchange(_ context.Context, _ string, auds []string, o *exchange.Origin) (*exchange.Result, error) {
	c.origin, c.auds = o, auds
	return &exchange.Result{Token: "t"}, nil
}

func TestExchangeOriginParsedFromWire(t *testing.T) {
	// The optional origin object (§5.5, OQ-studio-04) rides the request
	// verbatim; absent stays nil — wire-backward compatible.
	srv := New(Config{Exchanger: &captureExchanger{}})
	cap := &captureExchanger{}
	srv = New(Config{Exchanger: cap})
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/token/exchange",
		strings.NewReader(`{"credential":"c","audiences":["wp:studio:01940000-0000-7000-8000-000000000001"],"origin":{"runId":"8f3ac2","graderId":"llm-judge"}}`))
	srv.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("origin exchange: code %d body %s", w.Code, w.Body.String())
	}
	if cap.origin == nil || cap.origin.RunID != "8f3ac2" || cap.origin.GraderID != "llm-judge" {
		t.Fatalf("origin = %+v", cap.origin)
	}
	if len(cap.auds) != 1 || cap.auds[0] != "wp:studio:01940000-0000-7000-8000-000000000001" {
		t.Fatalf("audiences = %v", cap.auds)
	}
	cap2 := &captureExchanger{}
	srv2 := New(Config{Exchanger: cap2})
	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/v1/token/exchange", strings.NewReader(`{"credential":"c","audiences":["model"]}`))
	srv2.ServeHTTP(w2, req2)
	if w2.Code != http.StatusOK || cap2.origin != nil {
		t.Fatalf("absent origin: code %d origin %+v", w2.Code, cap2.origin)
	}
}

func TestExchangeRateLimitedPerSource(t *testing.T) {
	srv := New(Config{Exchanger: stubExchanger{}, ExchangeRateLimit: 1})
	post := func(remote string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/token/exchange", strings.NewReader(`{"credential":"c"}`))
		req.RemoteAddr = remote
		srv.ServeHTTP(w, req)
		return w
	}
	if w := post("192.0.2.1:1234"); w.Code != http.StatusOK {
		t.Fatalf("first exchange: code = %d body %s", w.Code, w.Body.String())
	}
	w := post("192.0.2.1:1234")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), ProblemTypePrefix+"rate-limited") {
		t.Fatalf("flooded exchange: code = %d body %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("429 must carry Retry-After")
	}
	if w := post("192.0.2.9:1234"); w.Code != http.StatusOK {
		t.Errorf("other source: code = %d, want 200", w.Code)
	}
}

func TestExchangeLimiterWindowRolls(t *testing.T) {
	l := newExchangeLimiter(2)
	t0 := time.Now()
	for i := 0; i < 2; i++ {
		if !l.Allow("10.0.0.1", t0) {
			t.Fatalf("attempt %d denied within budget", i+1)
		}
	}
	if l.Allow("10.0.0.1", t0.Add(30*time.Second)) {
		t.Error("over-budget attempt allowed in the same window")
	}
	if !l.Allow("10.0.0.1", t0.Add(61*time.Second)) {
		t.Error("window did not roll")
	}
}
