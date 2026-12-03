// Package e2e holds the lease-path end-to-end validation: a real-TLS
// 9443 refresh (URI-SAN peer extraction → live-digest check →
// policy-derived attribution → durable bind → ES256 mint) resolving and
// populating Record.Release on the 8443 surface. The compiled-policy
// stub stands in for the Gate pull; the full live path (real policy
// pull + attribution through Gate) is validated separately.
package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/exchange"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/leaseapi"
	"github.com/weftplane/weftplane-gateway/internal/leasev1"
	"github.com/weftplane/weftplane-gateway/internal/leasev1/leasev1connect"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/resolver"
	"github.com/weftplane/weftplane-gateway/internal/router"
	"github.com/weftplane/weftplane-gateway/internal/server"
)

const (
	digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	wsID   = "01940000-0000-7000-8000-000000000001"
	pjID   = "01940000-0000-7000-8000-000000000002"
	ref    = "c1/ns1/rel1"
)

func signerPEM(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

func loadSigners(t *testing.T, cur []byte) []*lease.Signer {
	t.Helper()
	signers, err := lease.LoadKeys(cur, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signers
}

// certs: a CA, a 127.0.0.1 server leaf, a spiffe client leaf.

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "wirecheck-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

func newLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, ips []net.IP, uris []*url.URL) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		IPAddresses:  ips,
		URIs:         uris,
	}
	if len(uris) == 0 {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.DNSNames = []string{"localhost"}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// memLeases mirrors lease.Store's observable semantics (find-or-create,
// bind by token hash, status lookup by hash) without Postgres — the
// durable store is livepg-tested.
type memLeases struct {
	mu     sync.Mutex
	ids    map[string]string
	tokens map[string]string
	next   int
}

func newMemLeases() *memLeases {
	return &memLeases{ids: map[string]string{}, tokens: map[string]string{}}
}

func (m *memLeases) EnsureLease(_ context.Context, ref, digest, ws string, pj *string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := ref + "|" + digest
	if id, ok := m.ids[key]; ok {
		return id, nil
	}
	m.next++
	id := fmt.Sprintf("01940000-0000-7000-8000-%012d", m.next)
	m.ids[key] = id
	return id, nil
}

func (m *memLeases) BindToken(_ context.Context, _ string, tokenHash []byte, audience string, _ *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tokens[string(tokenHash)] = "active|" + audience
	return nil
}

func (m *memLeases) StatusByTokenHash(_ context.Context, tokenHash []byte) (string, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.tokens[string(tokenHash)]
	if !ok {
		return "", "", lease.ErrUnknownLease
	}
	status, aud, _ := bytes.Cut([]byte(v), []byte("|"))
	return string(status), string(aud), nil
}

type fakeReleases struct{ digest string }

func (f fakeReleases) DigestFor(string) (string, bool) { return f.digest, true }

type fakeReviews struct {
	authenticated bool
	username      string
}

func (f fakeReviews) Create(context.Context, *authenticationv1.TokenReview, metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	return &authenticationv1.TokenReview{
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: f.authenticated,
			User:          authenticationv1.UserInfo{Username: f.username},
		},
	}, nil
}

// adapter/routing fakes (mirrors the server harness).

type fakeAdapter struct{ name string }

func (f *fakeAdapter) Provider() string { return f.name }
func (f *fakeAdapter) Capabilities() adapter.Capabilities {
	return adapter.Capabilities{Streaming: true}
}
func (f *fakeAdapter) Shape(context.Context, *adapter.NeutralRequest, adapter.ModelRef, bool) (*adapter.Request, error) {
	return &adapter.Request{Method: "POST", URL: "https://x.test/v1"}, nil
}
func (f *fakeAdapter) ShapePassthrough(_ context.Context, _, _ string, _ []byte, _ bool) (*adapter.Request, error) {
	return &adapter.Request{Method: "POST", URL: "https://x.test/v1"}, nil
}
func (f *fakeAdapter) ParsePassthrough([]byte) (*adapter.NeutralRequest, error) {
	return &adapter.NeutralRequest{}, nil
}
func (f *fakeAdapter) Dial(context.Context, *adapter.Request, string) (*adapter.Response, error) {
	return &adapter.Response{StatusCode: 200, Body: []byte(`{"u_in":10,"u_out":5}`)}, nil
}
func (f *fakeAdapter) ParseUsage([]byte) (adapter.Usage, bool) {
	return adapter.Usage{TokensIn: 10, TokensOut: 5, Source: adapter.UsageProviderReported}, true
}

func (f *fakeAdapter) ParseStreamUsage([]byte) (adapter.Usage, bool) { return adapter.Usage{}, false }

func (f *fakeAdapter) CostBasis(adapter.Usage, adapter.ModelRef, adapter.PriceTable) (adapter.CostBasis, error) {
	return adapter.CostBasis{}, errors.New("none")
}

type staticKeys struct{}

func (staticKeys) Key(context.Context, string, string) (string, error) { return "k", nil }

type memSink struct {
	mu   sync.Mutex
	recs []metering.Record
}

func (m *memSink) Send(_ context.Context, batch []metering.Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.recs = append(m.recs, batch...)
	return nil
}

// TestLeasePathEndToEnd validates the refresh machinery:
// over real mTLS, resolve on 8443, and prove Record.Release population.
func TestLeasePathEndToEnd(t *testing.T) {
	ctx := context.Background()
	signers := loadSigners(t, signerPEM(t))
	keys := lease.VerifyKeys(signers)
	leases := newMemLeases()

	doc := &policy.Document{
		Schema:         policy.SchemaVersion,
		ReleaseRef:     "ns1/rel1",
		ReleaseDigest:  digest,
		Routing:        policy.Routing{Mode: "gateway", Primary: &policy.Candidate{Provider: "fake-a", Model: "m-a"}},
		Constraints:    policy.Constraints{ModelAllowlist: []string{"m-a"}},
		Budget:         policy.Budget{PerRunMaxTokens: 1_000_000, PerDayTokens: 1_000_000},
		WorkspaceID:    wsID,
		ProjectID:      pjID,
		LeaseAudiences: []string{"model"},
	}
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) { return doc, nil }))

	// 9443: real TLS so the URI-SAN peer extraction and allowlist run
	// through the transport, not a test seam.
	ca, caKey := newCA(t)
	caPool := x509.NewCertPool()
	caPool.AddCert(ca)
	spiffe, err := url.Parse("spiffe://weftplane/ns/weftplane/sa/operator")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := leaseapi.NewService(leaseapi.Config{
		Signers:    signers,
		Releases:   fakeReleases{digest: digest},
		Policy:     pol,
		Leases:     leases,
		Metadata:   leaseapi.PolicyMetadata{Cache: pol},
		AllowedSAs: []string{"sa/operator"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	pattern, h := svc.Mount()
	mux.Handle(pattern, h)
	ts := httptest.NewUnstartedServer(mux)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{newLeaf(t, ca, caKey, "9443", []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, nil)},
		ClientCAs:    caPool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()
	defer ts.Close()
	client := leasev1connect.NewLeaseServiceClient(&http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{newLeaf(t, ca, caKey, "operator", nil, []*url.URL{spiffe})},
			MinVersion:   tls.VersionTLS12,
		}},
	}, ts.URL)

	refreshed, err := client.Refresh(ctx, connect.NewRequest(&leasev1.RefreshRequest{
		ReleaseRef:    ref,
		ReleaseDigest: digest,
		Audiences:     []string{"model"},
	}))
	if err != nil {
		t.Fatalf("9443 refresh: %v", err)
	}
	token := refreshed.Msg.Token
	if token == "" || refreshed.Msg.LeaseId == "" {
		t.Fatalf("refresh response incomplete: %+v", refreshed.Msg)
	}

	// 8443: resolver + JWKS + exchange, router through the same policy
	// cache, metering into a captured sink.
	sink := &memSink{}
	met := metering.New(sink, metering.Options{BatchSize: 1})
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	reg.Register(&fakeAdapter{name: "fake-a"})
	rt := router.New(router.Deps{
		Registry: reg, Policies: pol,
		Budgets: budget.NewEngine(budget.NoopStore{}),
		Keys:    staticKeys{},
		Meter:   met,
	})
	res, err := resolver.New(resolver.Options{Keys: keys, Status: leases})
	if err != nil {
		t.Fatal(err)
	}
	jwks, err := lease.JWKS(keys)
	if err != nil {
		t.Fatal(err)
	}
	exch, err := exchange.New(exchange.Config{
		Signers:      signers,
		Registry:     leases,
		TokenReviews: fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"},
	})
	if err != nil {
		t.Fatal(err)
	}
	agent := httptest.NewServer(server.New(server.Config{
		Router:    rt,
		Resolver:  res,
		JWKS:      jwks,
		Exchanger: exch,
	}))
	defer agent.Close()

	// Deny preserved without a token.
	resp, err := http.Post(agent.URL+"/v1/infer", "application/json", bytes.NewReader([]byte(`{"model":"m-a","messages":[]}`)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tokenless infer = %d (%s)", resp.StatusCode, body)
	}

	// The minted token resolves; the request routes; the metering
	// record carries the parsed release.
	req, _ := http.NewRequestWithContext(ctx, "POST", agent.URL+"/v1/infer",
		bytes.NewReader([]byte(`{"model":"m-a","maxTokens":100,"messages":[{"role":"user","content":"hi"}]}`)))
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("infer = %d (%s)", resp.StatusCode, body)
	}
	if err := met.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	sink.mu.Lock()
	recs := append([]metering.Record(nil), sink.recs...)
	sink.mu.Unlock()
	if len(recs) == 0 {
		t.Fatal("no metering record emitted")
	}
	want := metering.ReleaseRef{Cluster: "c1", Namespace: "ns1", Name: "rel1", Digest: digest}
	if recs[0].Release != want {
		t.Fatalf("record.Release = %+v, want %+v", recs[0].Release, want)
	}

	// JWKS published with the same keyset.
	resp, err = http.Get(agent.URL + "/.well-known/jwks.json")
	if err != nil {
		t.Fatal(err)
	}
	jw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("jwks = %d (%s)", resp.StatusCode, jw)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("jwks cache-control = %q, want no-store (stale keyset class)", cc)
	}
	var keyset struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(jw, &keyset); err != nil || len(keyset.Keys) != 1 {
		t.Fatalf("jwks shape: %s (%v)", jw, err)
	}

	// Lease introspection through the same token.
	req, _ = http.NewRequestWithContext(ctx, "GET", agent.URL+"/v1/leases/self", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	selfBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("leases/self = %d (%s)", resp.StatusCode, selfBody)
	}
	var self struct {
		LeaseID   string   `json:"leaseId"`
		Audiences []string `json:"audiences"`
		ExpiresAt string   `json:"expiresAt"`
	}
	if err := json.Unmarshal(selfBody, &self); err != nil {
		t.Fatal(err)
	}
	if self.LeaseID != refreshed.Msg.LeaseId || len(self.Audiences) != 1 || self.Audiences[0] != "weftplane-gateway:model" || self.ExpiresAt == "" {
		t.Fatalf("leases/self = %+v", self)
	}

	// Exchange: the core-credential stub error is distinct, and the SA
	// path authenticates then fails closed on attribution (no in-wave
	// tenancy source) — never a lease-invalid conflation.
	resp, err = http.Post(agent.URL+"/v1/token/exchange", "application/json", bytes.NewReader([]byte(`{"credential":"wfp-core-credential"}`)))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented || !bytes.Contains(body, []byte("core-credential-unsupported")) {
		t.Fatalf("core-credential stub = %d (%s)", resp.StatusCode, body)
	}
	saReq := []byte(`{"credential":"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJrdWJlcm5ldGVzIn0.sig","audiences":["model"]}`)
	resp, err = http.Post(agent.URL+"/v1/token/exchange", "application/json", bytes.NewReader(saReq))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(body, []byte("attribution-unavailable")) {
		t.Fatalf("SA path = %d (%s)", resp.StatusCode, body)
	}
}
