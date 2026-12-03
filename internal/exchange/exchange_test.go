package exchange

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/leaseapi"
)

const saToken = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJrdWJlcm5ldGVzIn0.sig"

func testSigner(t *testing.T) []*lease.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	p := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	signers, err := lease.LoadKeys(p, nil)
	if err != nil {
		t.Fatal(err)
	}
	return signers
}

type fakeReviews struct {
	err           error
	authenticated bool
	username      string
	last          *authenticationv1.TokenReview
}

func (f *fakeReviews) Create(_ context.Context, r *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	f.last = r
	if f.err != nil {
		return nil, f.err
	}
	return &authenticationv1.TokenReview{
		Status: authenticationv1.TokenReviewStatus{
			Authenticated: f.authenticated,
			User:          authenticationv1.UserInfo{Username: f.username},
		},
	}, nil
}

type fakeRegistry struct {
	leases map[string]string
	bound  map[string]string
	next   int
}

func newFakeRegistry() *fakeRegistry {
	return &fakeRegistry{leases: map[string]string{}, bound: map[string]string{}}
}

func (f *fakeRegistry) EnsureLease(_ context.Context, ref, digest, ws string, pj *string) (string, error) {
	key := ref + "|" + digest
	if id, ok := f.leases[key]; ok {
		return id, nil
	}
	f.next++
	id := fmt.Sprintf("lease-%d", f.next)
	f.leases[key] = id
	return id, nil
}

func (f *fakeRegistry) BindToken(_ context.Context, leaseID string, tokenHash []byte, audience string, _ *time.Time) error {
	f.bound[string(tokenHash)] = audience + "@" + leaseID
	return nil
}

type fakeTenancy struct {
	ws, pj string
	err    error
}

func (f fakeTenancy) SessionTenant(_ context.Context, _ string) (string, string, error) {
	return f.ws, f.pj, f.err
}

func service(t *testing.T, mut func(*Config)) (*Service, *fakeReviews, *fakeRegistry) {
	t.Helper()
	reviews := &fakeReviews{}
	reg := newFakeRegistry()
	cfg := Config{
		Signers:      testSigner(t),
		Registry:     reg,
		TokenReviews: reviews,
		Now:          func() time.Time { return time.Unix(1700000000, 0) },
	}
	if mut != nil {
		mut(&cfg)
	}
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc, reviews, reg
}

func wantErr(t *testing.T, err error, status int, slug string) {
	t.Helper()
	if err == nil {
		t.Fatalf("want %d/%s, got success", status, slug)
	}
	var xe *Error
	if !errors.As(err, &xe) {
		t.Fatalf("want problem-typed error, got %v", err)
	}
	if xe.Status != status || xe.Slug != slug {
		t.Fatalf("got %d/%s, want %d/%s", xe.Status, xe.Slug, status, slug)
	}
}

func TestNewRequiresDeps(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
	svc, _, _ := service(t, nil)
	if svc == nil {
		t.Fatal("service not built")
	}
}

func TestExchangeCoreCredentialDistinctStub(t *testing.T) {
	// Ruling #3: non-JWT credentials (core service-principal) get their
	// own fail-closed error, never a lease-invalid conflation.
	svc, reviews, _ := service(t, nil)
	_, err := svc.Exchange(context.Background(), "wfp-core-credential-12345", []string{"model"}, nil)
	wantErr(t, err, 501, "core-credential-unsupported")
	if reviews.last != nil {
		t.Error("core credential must not reach TokenReview")
	}
}

func TestExchangeRejectsBadRequests(t *testing.T) {
	svc, _, _ := service(t, nil)
	_, err := svc.Exchange(context.Background(), " ", nil, nil)
	wantErr(t, err, 400, "bad-request")
	_, err = svc.Exchange(context.Background(), saToken, []string{"model", "studio"}, nil)
	wantErr(t, err, 400, "bad-request")
}

func TestExchangeSAPath(t *testing.T) {
	reviews := &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"}
	svc, _, reg := service(t, func(c *Config) {
		c.TokenReviews = reviews
		c.Tenancy = fakeTenancy{ws: "01940000-0000-7000-8000-000000000001", pj: "01940000-0000-7000-8000-000000000002"}
	})
	res, err := svc.Exchange(context.Background(), saToken, []string{"model", "model", "mcp"}, nil)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if reviews.last == nil || reviews.last.Spec.Token != saToken {
		t.Fatal("presented token not reviewed")
	}
	if len(reviews.last.Spec.Audiences) != 1 || reviews.last.Spec.Audiences[0] != "weftplane-gateway" {
		t.Fatalf("review audiences = %v", reviews.last.Spec.Audiences)
	}
	if len(res.Audiences) != 2 || res.Audiences[0] != "model" || res.Audiences[1] != "mcp" {
		t.Fatalf("granted = %v, want [model mcp] (deduped)", res.Audiences)
	}
	if res.ExpiresAt.Sub(time.Unix(1700000000, 0)) != lease.TokenTTL {
		t.Fatalf("expiry = %v", res.ExpiresAt)
	}
	if len(reg.bound) != 1 {
		t.Fatalf("bind calls = %d", len(reg.bound))
	}
}

func TestExchangeSAPathFullMintVerifies(t *testing.T) {
	signers := testSigner(t)
	cfg := Config{
		Signers:      signers,
		Registry:     newFakeRegistry(),
		TokenReviews: &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"},
		Tenancy:      fakeTenancy{ws: "01940000-0000-7000-8000-000000000001"},
		Now:          func() time.Time { return time.Unix(1700000000, 0) },
	}
	svc, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Exchange(context.Background(), saToken, []string{"a2a"}, nil)
	if err != nil {
		t.Fatalf("exchange: %v", err)
	}
	claims, err := lease.Verify(lease.VerifyKeys(signers), res.Token, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("minted token does not verify: %v", err)
	}
	if claims.LeaseID != "lease-1" {
		t.Fatalf("sub = %q", claims.LeaseID)
	}
	if claims.ReleaseRef != "sa/w1/ci" {
		t.Fatalf("ref = %q", claims.ReleaseRef)
	}
	if claims.ReleaseDigest != "" {
		t.Fatalf("digest = %q, want empty (session lease)", claims.ReleaseDigest)
	}
	if claims.WorkspaceID != "01940000-0000-7000-8000-000000000001" {
		t.Fatalf("ws = %q", claims.WorkspaceID)
	}
	if !claims.HasAudience("a2a") {
		t.Fatalf("aud = %v", claims.Aud)
	}
}

func TestExchangeTokenReviewFailures(t *testing.T) {
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{err: errors.New("apiserver down")}
	})
	_, err := svc.Exchange(context.Background(), saToken, []string{"model"}, nil)
	wantErr(t, err, 503, "token-review-unavailable")

	svc, _, _ = service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: false}
	})
	_, err = svc.Exchange(context.Background(), saToken, nil, nil)
	wantErr(t, err, 401, "lease-invalid")

	svc, _, _ = service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "alice"}
	})
	_, err = svc.Exchange(context.Background(), saToken, nil, nil)
	wantErr(t, err, 401, "lease-invalid")
}

func TestExchangeAttributionFailsClosedAfterAuthn(t *testing.T) {
	// Nil tenancy: the credential is VALID (authenticated SA) but no
	// derived attribution source exists — attribution-unavailable, NOT
	// lease-invalid (the credential is not the problem).
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"}
	})
	_, err := svc.Exchange(context.Background(), saToken, []string{"model"}, nil)
	wantErr(t, err, 503, "attribution-unavailable")

	svc, _, _ = service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"}
		c.Tenancy = fakeTenancy{err: errors.New("core down")}
	})
	_, err = svc.Exchange(context.Background(), saToken, []string{"model"}, nil)
	wantErr(t, err, 503, "attribution-unavailable")
}

func TestExchangeRegistryFailure(t *testing.T) {
	// Registry failures carry their own slug — attribution succeeded;
	// the durable store failed (attribution-unavailable now means ONLY
	// the TenancySource path).
	svc, _, _ := service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"}
		c.Tenancy = fakeTenancy{ws: "01940000-0000-7000-8000-000000000001"}
		c.Registry = failingRegistry{failEnsure: true}
	})
	_, err := svc.Exchange(context.Background(), saToken, []string{"model"}, nil)
	wantErr(t, err, 503, "lease-registry-unavailable")

	svc, _, _ = service(t, func(c *Config) {
		c.TokenReviews = &fakeReviews{authenticated: true, username: "system:serviceaccount:w1:ci"}
		c.Tenancy = fakeTenancy{ws: "01940000-0000-7000-8000-000000000001"}
		c.Registry = failingRegistry{}
	})
	_, err = svc.Exchange(context.Background(), saToken, []string{"model"}, nil)
	wantErr(t, err, 503, "lease-registry-unavailable")
}

type failingRegistry struct{ failEnsure bool }

func (f failingRegistry) EnsureLease(context.Context, string, string, string, *string) (string, error) {
	if f.failEnsure {
		return "", errors.New("pg down")
	}
	return "lease-1", nil
}

func (failingRegistry) BindToken(context.Context, string, []byte, string, *time.Time) error {
	return errors.New("pg down")
}

func TestSessionRef(t *testing.T) {
	ref, ok := sessionRef("system:serviceaccount:w1:ci")
	if !ok || ref != "sa/w1/ci" {
		t.Fatalf("ref=%q ok=%v", ref, ok)
	}
	if _, ok := sessionRef("alice"); ok {
		t.Fatal("non-SA accepted")
	}
	if _, ok := sessionRef("system:serviceaccount:w1"); ok {
		t.Fatal("malformed SA accepted")
	}
	if _, ok := sessionRef("system:serviceaccount:w1:a:b"); ok {
		t.Fatal("over-segmented SA accepted")
	}
}

func TestValidAudienceExportMatchesOpenapi(t *testing.T) {
	for _, a := range []string{"model", "mcp", "a2a"} {
		if !leaseapi.ValidAudience(a) {
			t.Errorf("audience %q must be valid", a)
		}
	}
	if leaseapi.ValidAudience("studio") {
		t.Error("out-of-band audience valid")
	}
}
