package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-gateway/internal/a2apeers"
	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/server"
)

type stubPinger struct{ err error }

func (s stubPinger) Ping(context.Context) error { return s.err }

type stubProber struct{ err error }

func (s stubProber) Probe(context.Context) error { return s.err }

func TestReadyzChecksDependencies(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	down := errors.New("down")
	cases := []struct {
		name   string
		reg    *adapter.Registry
		pinger outboxPinger
		probe  policyProber
		code   int
		body   string
	}{
		{"healthy", reg, stubPinger{}, stubProber{}, http.StatusOK, "ok"},
		{"optional deps unwired", reg, nil, nil, http.StatusOK, "ok"},
		{"no adapters", &adapter.Registry{}, stubPinger{}, stubProber{}, http.StatusServiceUnavailable, "no adapters"},
		{"store down", reg, stubPinger{down}, stubProber{}, http.StatusServiceUnavailable, "outbox unreachable"},
		{"policy down", reg, stubPinger{}, stubProber{down}, http.StatusServiceUnavailable, "policy pull unreachable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := readyzHandler(log, tc.reg, tc.pinger, tc.probe)
			w := httptest.NewRecorder()
			h(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.body) {
				t.Errorf("readyz = %d %q, want %d %q", w.Code, w.Body.String(), tc.code, tc.body)
			}
		})
	}
}

func TestFeatureFlagsFromEnv(t *testing.T) {
	t.Setenv("WFP_FEATURE_MCP_PROXY", "")
	t.Setenv("WFP_FEATURE_A2A", "")
	t.Setenv("WFP_FEATURE_DIRECT_PATH", "")
	if f := featureFlagsFromEnv(); !f.mcpProxy || !f.a2a || !f.directPath {
		t.Errorf("defaults = %+v, want all enabled", f)
	}
	t.Setenv("WFP_FEATURE_MCP_PROXY", "false")
	t.Setenv("WFP_FEATURE_A2A", "0")
	t.Setenv("WFP_FEATURE_DIRECT_PATH", "false")
	if f := featureFlagsFromEnv(); f.mcpProxy || f.a2a || f.directPath {
		t.Errorf("disabled = %+v, want all disabled", f)
	}
}

type stubResolver struct {
	lease *server.Lease
	err   error
}

func (s stubResolver) Resolve(context.Context, string) (*server.Lease, error) {
	return s.lease, s.err
}

func TestOriginValidator(t *testing.T) {
	if _, err := (originValidator{}).ValidateOrigin(context.Background(), "t"); err == nil {
		t.Error("nil resolver must fail closed")
	}
	if _, err := (originValidator{resolver: stubResolver{err: errors.New("bad")}}).ValidateOrigin(context.Background(), "t"); err == nil {
		t.Error("resolver error must propagate")
	}
	ref := metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: "sha256:rel"}
	l := &server.Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: "sha256:rel", WorkspaceID: "ws",
		ProjectID: "p", LeaseID: "l1", Release: ref,
	}
	o, err := (originValidator{resolver: stubResolver{lease: l}}).ValidateOrigin(context.Background(), "t")
	if err != nil {
		t.Fatal(err)
	}
	if o.ReleaseRef != "c/ns/rel" || o.ReleaseDigest != l.ReleaseDigest || o.WorkspaceID != "ws" || o.LeaseID != "l1" || o.Release != ref {
		t.Errorf("origin = %+v", o)
	}
}

func testLeaseSigners(t *testing.T) []*lease.Signer {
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
	return signers
}

func agentHandler(t *testing.T, features featureFlags, peers server.A2AResolver) http.Handler {
	t.Helper()
	ref := metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: "sha256:rel"}
	l := &server.Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: "sha256:rel", WorkspaceID: "ws",
		ProjectID: "p", LeaseID: "l1", Release: ref,
		Audiences: []string{
			lease.AudiencePrefix + "model",
			lease.AudiencePrefix + "mcp",
			lease.AudiencePrefix + "a2a",
		},
	}
	return agentServer(
		slog.New(slog.NewTextHandler(io.Discard, nil)),
		policy.NewCache(stubFetcher{}),
		adapter.NewRegistry(adapter.RegistryConfig{}),
		metering.New(nil, metering.Options{}),
		nil,
		&leaseAuth{resolver: stubResolver{lease: l}, signers: testLeaseSigners(t)},
		budget.NewRunBudgets(),
		budget.NewEngine(budget.NoopStore{}),
		budgetCeiling{},
		features,
		peers,
	)
}

func TestAgentServerMCPWiring(t *testing.T) {
	req := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/mcp/ws/srv/sha256:t/messages", strings.NewReader(`{"jsonrpc":"2.0","method":"tools/list","id":1}`))
		r.Header.Set("Authorization", "Bearer t")
		return r
	}
	w := httptest.NewRecorder()
	agentHandler(t, featureFlags{mcpProxy: true, a2a: true}, nil).ServeHTTP(w, req())
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "mcp-not-allowed") {
		t.Errorf("mcp enabled = %d %s, want 403 mcp-not-allowed (proxy wired)", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	agentHandler(t, featureFlags{mcpProxy: false, a2a: true}, nil).ServeHTTP(w, req())
	if w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), "MCP egress is not configured") {
		t.Errorf("mcp disabled = %d %s, want 501", w.Code, w.Body.String())
	}
}

func TestAgentServerA2AWiring(t *testing.T) {
	req := func() *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/v1/a2a", strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer t")
		r.Header.Set("X-WFP-Peer-Workspace", "ws2")
		r.Header.Set("X-WFP-Peer-Release", "rel2")
		r.Header.Set("X-WFP-Peer-Digest", "sha256:peer")
		return r
	}
	empty, err := a2apeers.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	agentHandler(t, featureFlags{mcpProxy: true, a2a: true}, empty).ServeHTTP(w, req())
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "a2a-peer-not-allowed") {
		t.Errorf("a2a empty registry = %d %s, want 403 a2a-peer-not-allowed", w.Code, w.Body.String())
	}
	configured, err := a2apeers.New([]a2apeers.Entry{{
		Workspace: "ws2", Release: "rel2", Digest: "sha256:peer", URL: "https://peer.example", InCluster: false,
	}})
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	agentHandler(t, featureFlags{mcpProxy: true, a2a: true}, configured).ServeHTTP(w, req())
	// Reaches the forwarder: origin validated, policy pull fails closed.
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "policy-unavailable") {
		t.Errorf("a2a configured = %d %s, want 429 policy-unavailable", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	agentHandler(t, featureFlags{mcpProxy: true, a2a: false}, configured).ServeHTTP(w, req())
	if w.Code != http.StatusNotImplemented || !strings.Contains(w.Body.String(), "A2A forwarding is not configured") {
		t.Errorf("a2a disabled = %d %s, want 501", w.Code, w.Body.String())
	}
}

func TestOpsServerMetricsBudgets(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	meter := metering.New(nil, metering.Options{})
	eng := budget.NewEngine(budget.NoopStore{})
	if _, err := eng.Reserve(context.Background(), []budget.ScopeCap{
		{Scope: "release/r", Window: budget.WindowRun, Cap: 100},
	}, 10); err != nil {
		t.Fatal(err)
	}
	eng.RecordRateLimited()

	srv, err := opsServer(log, nil, meter, nil, reg, nil, eng)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	for _, want := range []string{
		"weftplane_gateway_budget_reservations_total 1",
		"weftplane_gateway_budget_degraded_total 0",
		`weftplane_gateway_budget_denied_total{reason="rate_limited"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics body missing %q\n%s", want, body)
		}
	}

	srv, err = opsServer(log, nil, meter, nil, reg, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	srv.Handler.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(w.Body.String(), "weftplane_gateway_budget_") {
		t.Errorf("nil budget engine must omit budget metrics:\n%s", w.Body.String())
	}
}
