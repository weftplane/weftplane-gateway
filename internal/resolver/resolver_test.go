package resolver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/metering"
)

func testSigner(t *testing.T) *lease.Signer {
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
	return signers[0]
}

type fakeStatus struct {
	calls  int
	status string
	err    error
}

func (f *fakeStatus) StatusByTokenHash(_ context.Context, _ []byte) (string, string, error) {
	f.calls++
	return f.status, "", f.err
}

const (
	testRef    = "c1/ns1/rel1"
	testDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	testWS     = "01940000-0000-7000-8000-000000000001"
	testPJ     = "01940000-0000-7000-8000-000000000002"
)

var now = time.Unix(1700000000, 0)

func minted(t *testing.T, s *lease.Signer, ref, digest string) string {
	t.Helper()
	token, err := s.Mint(lease.Claims{
		LeaseID:       "01940000-0000-7000-8000-000000000009",
		Aud:           []string{lease.AudiencePrefix + "model"},
		ReleaseRef:    ref,
		ReleaseDigest: digest,
		WorkspaceID:   testWS,
		ProjectID:     testPJ,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func TestNewRejectsIncompleteConfig(t *testing.T) {
	if _, err := New(Options{}); err == nil {
		t.Fatal("no-keys config accepted")
	}
	if _, err := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{testSigner(t)})}); err == nil {
		t.Fatal("no-status config accepted")
	}
}

func TestResolveHappyPath(t *testing.T) {
	s := testSigner(t)
	st := &fakeStatus{status: "active"}
	r, err := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	l, err := r.Resolve(context.Background(), minted(t, s, testRef, testDigest))
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if l.LeaseID != "01940000-0000-7000-8000-000000000009" ||
		l.ReleaseRef != testRef || l.ReleaseDigest != testDigest ||
		l.WorkspaceID != testWS || l.ProjectID != testPJ {
		t.Fatalf("lease = %+v", l)
	}
	if l.Release != (metering.ReleaseRef{Cluster: "c1", Namespace: "ns1", Name: "rel1", Digest: testDigest}) {
		t.Fatalf("release = %+v", l.Release)
	}
	if len(l.Audiences) != 1 || l.Audiences[0] != "weftplane-gateway:model" {
		t.Fatalf("audiences = %v", l.Audiences)
	}
	if !l.ExpiresAt.Equal(now.Add(lease.TokenTTL).UTC()) {
		t.Fatalf("expiresAt = %v", l.ExpiresAt)
	}
}

func TestResolveDeniesAllFailures(t *testing.T) {
	s := testSigner(t)
	other := testSigner(t)
	r, err := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: &fakeStatus{status: "active"}, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// Rogue signer.
	if _, err := r.Resolve(context.Background(), minted(t, other, testRef, testDigest)); !errors.Is(err, lease.ErrInvalidToken) {
		t.Fatalf("rogue signer: %v", err)
	}
	// Malformed ref.
	if _, err := r.Resolve(context.Background(), minted(t, s, "justone", testDigest)); !errors.Is(err, lease.ErrInvalidToken) {
		t.Fatalf("malformed ref: %v", err)
	}
	// Inactive lease.
	st := &fakeStatus{status: "revoked"}
	r2, _ := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return now }})
	if _, err := r2.Resolve(context.Background(), minted(t, s, testRef, testDigest)); !errors.Is(err, lease.ErrInvalidToken) {
		t.Fatalf("revoked lease: %v", err)
	}
	// Unknown lease.
	st = &fakeStatus{err: lease.ErrUnknownLease}
	r3, _ := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return now }})
	if _, err := r3.Resolve(context.Background(), minted(t, s, testRef, testDigest)); !errors.Is(err, lease.ErrInvalidToken) {
		t.Fatalf("unknown lease: %v", err)
	}
	// Transient status error denies too.
	st = &fakeStatus{err: errors.New("pg down")}
	r4, _ := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return now }})
	if _, err := r4.Resolve(context.Background(), minted(t, s, testRef, testDigest)); !errors.Is(err, lease.ErrInvalidToken) {
		t.Fatalf("transient error: %v", err)
	}
}

func TestStatusCacheTTL(t *testing.T) {
	s := testSigner(t)
	st := &fakeStatus{status: "active"}
	clock := now
	r, _ := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return clock }, TTL: 5 * time.Second})
	token := minted(t, s, testRef, testDigest)
	if _, err := r.Resolve(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(1 * time.Second)
	if _, err := r.Resolve(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if st.calls != 1 {
		t.Fatalf("cached window re-queried: %d calls", st.calls)
	}
	clock = clock.Add(5 * time.Second) // past the 5s TTL
	if _, err := r.Resolve(context.Background(), token); err != nil {
		t.Fatal(err)
	}
	if st.calls != 2 {
		t.Fatalf("expired entry not refreshed: %d calls", st.calls)
	}
}

func TestTransientErrorsNeverCache(t *testing.T) {
	s := testSigner(t)
	st := &fakeStatus{err: errors.New("pg down")}
	clock := now
	r, _ := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return clock }})
	token := minted(t, s, testRef, testDigest)
	for i := 0; i < 3; i++ {
		if _, err := r.Resolve(context.Background(), token); !errors.Is(err, lease.ErrInvalidToken) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if st.calls != 3 {
		t.Fatalf("transient failure cached: %d calls", st.calls)
	}
	st.err = nil
	st.status = "active"
	if _, err := r.Resolve(context.Background(), token); err != nil {
		t.Fatalf("recovery not seen: %v", err)
	}
}

func TestUnknownLeaseCachesNegative(t *testing.T) {
	s := testSigner(t)
	st := &fakeStatus{err: lease.ErrUnknownLease}
	clock := now
	r, _ := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return clock }, TTL: 5 * time.Second})
	token := minted(t, s, testRef, testDigest)
	for i := 0; i < 3; i++ {
		if _, err := r.Resolve(context.Background(), token); !errors.Is(err, lease.ErrInvalidToken) {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if st.calls != 1 {
		t.Fatalf("definitive miss not cached: %d calls", st.calls)
	}
}

func TestSessionRefParsesWithSAMarker(t *testing.T) {
	s := testSigner(t)
	st := &fakeStatus{status: "active"}
	r, _ := New(Options{Keys: lease.VerifyKeys([]*lease.Signer{s}), Status: st, Now: func() time.Time { return now }})
	l, err := r.Resolve(context.Background(), minted(t, s, "sa/w1/ci", ""))
	if err != nil {
		t.Fatal(err)
	}
	if l.Release.Cluster != "sa" || l.Release.Namespace != "w1" || l.Release.Name != "ci" || l.Release.Digest != "" {
		t.Fatalf("release = %+v", l.Release)
	}
}
