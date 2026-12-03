package leaseapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-gateway/internal/lease"
	leasev1 "github.com/weftplane/weftplane-gateway/internal/leasev1"
	leasev1connect "github.com/weftplane/weftplane-gateway/internal/leasev1/leasev1connect"
	"github.com/weftplane/weftplane-gateway/internal/policy"
)

var testDigest = "sha256:" + strings.Repeat("a", 64)

type fakeReleases struct {
	digest string
	live   bool
}

func (f fakeReleases) DigestFor(string) (string, bool) { return f.digest, f.live }

type fakeRegistry struct {
	id      string
	ensured int
	bound   int
	err     error
}

func (f *fakeRegistry) EnsureLease(context.Context, string, string, string, *string) (string, error) {
	f.ensured++
	return f.id, f.err
}

func (f *fakeRegistry) BindToken(context.Context, string, []byte, string, *time.Time) error {
	f.bound++
	return f.err
}

type fakeMeta struct{ ws, pj string }

func (f fakeMeta) LeaseMetadata(context.Context, string, string) (string, string, error) {
	return f.ws, f.pj, nil
}

func policyCache(t *testing.T, audiences []string) *policy.Cache {
	t.Helper()
	return policy.NewCache(policy.FetcherFunc(func(_ context.Context, digest string) (*policy.Document, error) {
		return &policy.Document{
			Schema: policy.SchemaVersion, ReleaseDigest: digest,
			LeaseAudiences: audiences,
		}, nil
	}))
}

func signer(t *testing.T) []*lease.Signer {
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

func service(t *testing.T, mut func(*Config)) (*Service, *fakeRegistry) {
	t.Helper()
	reg := &fakeRegistry{id: "lease-7"}
	cfg := Config{
		Signers:  signer(t),
		Releases: fakeReleases{digest: testDigest, live: true},
		Policy:   policyCache(t, []string{"model", "mcp"}),
		Leases:   reg,
		Metadata: fakeMeta{ws: "0b14c71e-6a5f-4a3e-9d5a-6f1f0d2b3001"},
		Now:      func() time.Time { return time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC) },
	}
	if mut != nil {
		mut(&cfg)
	}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return svc, reg
}

func refreshReq(ref, digest string, audiences ...string) *connect.Request[leasev1.RefreshRequest] {
	return connect.NewRequest(&leasev1.RefreshRequest{
		ReleaseRef: ref, ReleaseDigest: digest, Audiences: audiences,
	})
}

// A denied refresh must present as one of the enumerated connect codes —
// a helper asserting the exact code keeps the failure-mode table honest.
func wantCode(t *testing.T, err error, code connect.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("want %v, got success", code)
	}
	if c := connect.CodeOf(err); c != code {
		t.Fatalf("code = %v, want %v (err %v)", c, code, err)
	}
}

func TestRefreshDeniedWithoutPeer(t *testing.T) {
	svc, _ := service(t, nil)
	_, err := svc.Refresh(context.Background(), refreshReq("c/ns/name", testDigest))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestRefreshHappyPath(t *testing.T) {
	svc, reg := service(t, nil)
	ctx := context.WithValue(context.Background(), peerKey{}, []string{"ns/weftplane/sa/operator"})
	resp, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest))
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if reg.ensured != 1 || reg.bound != 1 {
		t.Fatalf("registry calls: ensured=%d bound=%d", reg.ensured, reg.bound)
	}
	if resp.Msg.LeaseId != "lease-7" || resp.Msg.Token == "" {
		t.Fatalf("response: %+v", resp.Msg)
	}
	// The minted token verifies and carries the granted audiences.
	// Verify on the service clock — wall time drifts past the pinned
	// harness mint (the 2026-11-25 rollover reddened this for a day).
	claims, err := lease.Verify(lease.VerifyKeys(svc.cfg.Signers), resp.Msg.Token, svc.cfg.Now())
	if err != nil {
		t.Fatalf("token verify: %v", err)
	}
	if claims.LeaseID != "lease-7" || !claims.HasAudience("model") || claims.HasAudience("a2a") {
		t.Fatalf("claims = %+v", claims)
	}
	if claims.ReleaseRef != "c/ns/name" || claims.WorkspaceID != "0b14c71e-6a5f-4a3e-9d5a-6f1f0d2b3001" {
		t.Fatalf("binding claims missing: %+v", claims)
	}
}

func TestRefreshFailures(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Config)
		code connect.Code
	}{
		{"no releases source", func(c *Config) { c.Releases = nil }, connect.CodeFailedPrecondition},
		{"release not live", func(c *Config) { c.Releases = fakeReleases{live: false} }, connect.CodeFailedPrecondition},
		{"digest mismatch", func(c *Config) { c.Releases = fakeReleases{digest: "sha256:" + strings.Repeat("b", 64), live: true} }, connect.CodeFailedPrecondition},
		{"no policy", func(c *Config) { c.Policy = nil }, connect.CodeUnavailable},
		{"no metadata", func(c *Config) { c.Metadata = nil }, connect.CodeFailedPrecondition},
		{"no registry", func(c *Config) { c.Leases = nil }, connect.CodeUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := service(t, tc.mut)
			ctx := context.WithValue(context.Background(), peerKey{}, []string{"sa/operator"})
			_, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest))
			wantCode(t, err, tc.code)
		})
	}
}

func TestRefreshAudienceRules(t *testing.T) {
	// Requested-not-configured is refused, never silently intersected.
	svc, _ := service(t, nil)
	ctx := context.WithValue(context.Background(), peerKey{}, []string{"sa/operator"})
	_, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest, "model", "a2a"))
	wantCode(t, err, connect.CodePermissionDenied)

	// Unknown audience names are refused outright.
	_, err = svc.Refresh(ctx, refreshReq("c/ns/name", testDigest, "studio"))
	wantCode(t, err, connect.CodePermissionDenied)

	// Empty request takes the configured set; subset requests are fine.
	resp, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest))
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Msg.Audiences) != 2 {
		t.Fatalf("audiences = %v, want the configured pair", resp.Msg.Audiences)
	}
	if _, err = svc.Refresh(ctx, refreshReq("c/ns/name", testDigest, "mcp")); err != nil {
		t.Fatalf("subset refresh: %v", err)
	}
}

func TestRefreshPolicyConfiguresNoAudiences(t *testing.T) {
	svc, _ := service(t, func(c *Config) { c.Policy = policyCache(t, nil) })
	ctx := context.WithValue(context.Background(), peerKey{}, []string{"sa/operator"})
	_, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestRefreshMalformedArguments(t *testing.T) {
	svc, _ := service(t, nil)
	ctx := context.WithValue(context.Background(), peerKey{}, []string{"sa/operator"})
	_, err := svc.Refresh(ctx, refreshReq("ns/name", testDigest)) // no cluster
	wantCode(t, err, connect.CodeInvalidArgument)
	_, err = svc.Refresh(ctx, refreshReq("c/ns/name", "sha256:xyz"))
	wantCode(t, err, connect.CodeInvalidArgument)
}

func TestRefreshRegistryErrorIsUnavailable(t *testing.T) {
	svc, _ := service(t, nil)
	ctx := context.WithValue(context.Background(), peerKey{}, []string{"sa/operator"})
	// Inject failure via a registry that errors.
	cfg := Config{
		Signers: svc.cfg.Signers, Releases: svc.cfg.Releases, Policy: svc.cfg.Policy,
		Leases: &fakeRegistry{err: errors.New("down")}, Metadata: svc.cfg.Metadata,
	}
	broken, err := NewService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = broken.Refresh(ctx, refreshReq("c/ns/name", testDigest))
	wantCode(t, err, connect.CodeUnavailable)
}

func TestNewServiceRequiresSigner(t *testing.T) {
	if _, err := NewService(Config{}); err == nil {
		t.Fatal("no-signer config accepted")
	}
}

func TestPeerAllowlist(t *testing.T) {
	cases := []struct {
		allowed []string
		ids     []string
		want    bool
	}{
		{[]string{"sa/operator"}, []string{"ns/weftplane/sa/operator"}, true},
		{[]string{"sa/operator"}, []string{"ns/other/sa/operator"}, true},
		{[]string{"ns/weftplane/sa/operator"}, []string{"ns/other/sa/operator"}, false},
		{[]string{"ns/weftplane/sa/operator"}, []string{"ns/weftplane/sa/operator"}, true},
		{[]string{"sa/operator"}, []string{"ns/weftplane/sa/gateway"}, false},
		{[]string{}, []string{"ns/weftplane/sa/operator"}, false},
		{[]string{"sa/operator"}, nil, false},
		{[]string{"sa/gateway", "sa/operator"}, []string{"ns/x/sa/gateway"}, true},
	}
	for _, tc := range cases {
		if got := peerAllowed(tc.allowed, tc.ids); got != tc.want {
			t.Errorf("peerAllowed(%v, %v) = %v, want %v", tc.allowed, tc.ids, got, tc.want)
		}
	}
}

func TestSpiffeIDs(t *testing.T) {
	cert := &x509.Certificate{URIs: parseURLs(t,
		"spiffe://weftplane/ns/weftplane/sa/operator",
		"https://other.example/path",
		"spiffe://weftplane/other",
	)}
	ids := spiffeIDs(cert)
	if len(ids) != 1 || ids[0] != "ns/weftplane/sa/operator" {
		t.Fatalf("ids = %v", ids)
	}
}

func TestWithPeerIDNoTLSDenies(t *testing.T) {
	// No TLS handshake data → empty identities → the service denies.
	// Exercised through the real connect transport so the denial is the
	// service's, not an encoding artifact.
	svc, _ := service(t, nil)
	pattern, h := svc.Mount()
	mux := http.NewServeMux()
	mux.Handle(pattern, withPeerID(h))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	client := leasev1connect.NewLeaseServiceClient(ts.Client(), ts.URL)
	_, err := client.Refresh(context.Background(), refreshReq("c/ns/name", testDigest))
	wantCode(t, err, connect.CodePermissionDenied)
}

func parseURLs(t *testing.T, raw ...string) []*url.URL {
	t.Helper()
	out := make([]*url.URL, 0, len(raw))
	for _, r := range raw {
		u, err := url.Parse(r)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, u)
	}
	return out
}

func TestRefreshOutOfWorkConfiguredAudienceFiltered(t *testing.T) {
	// An out-of-band entry in the compiled document must not mint
	// verbatim — the empty-request path returns the filtered set, and
	// the out-of-band name is still refused when requested explicitly.
	svc, _ := service(t, func(c *Config) {
		c.Policy = policyCache(t, []string{"model", "studio"})
	})
	ctx := context.WithValue(context.Background(), peerKey{}, []string{"sa/operator"})
	resp, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest))
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if len(resp.Msg.Audiences) != 1 || resp.Msg.Audiences[0] != "model" {
		t.Fatalf("audiences = %v, want [model]", resp.Msg.Audiences)
	}
	_, err = svc.Refresh(ctx, refreshReq("c/ns/name", testDigest, "studio"))
	wantCode(t, err, connect.CodePermissionDenied)
}

type stubMeta struct {
	err error
	ws  string
}

func (f stubMeta) LeaseMetadata(context.Context, string, string) (string, string, error) {
	if f.err != nil {
		return "", "", f.err
	}
	return f.ws, "", nil
}

func TestRefreshMetadataRefusalLogsIdentityStrings(t *testing.T) {
	cases := []struct {
		name string
		meta MetadataSource
	}{
		{"erroring", stubMeta{err: errors.New("gate unreachable")}},
		{"empty-workspace", stubMeta{ws: ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			svc, _ := service(t, func(c *Config) {
				c.Metadata = tc.meta
				c.Log = slog.New(slog.NewTextHandler(&buf, nil))
			})
			ctx := context.WithValue(context.Background(), peerKey{}, []string{"ns/weftplane/sa/operator"})
			_, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest))
			wantCode(t, err, connect.CodeFailedPrecondition)
			out := buf.String()
			if !strings.Contains(out, "lease metadata unavailable") ||
				!strings.Contains(out, testDigest) || !strings.Contains(out, "c/ns/name") {
				t.Fatalf("warn missing identity strings: %q", out)
			}
			// Attribution values never ride the log line.
			if strings.Contains(out, "0b14c71e-6a5f-4a3e-9d5a-6f1f0d2b3001") {
				t.Fatalf("workspace id leaked to log: %q", out)
			}
		})
	}
}

func TestRefreshMetadataRefusalNilLoggerSilent(t *testing.T) {
	svc, _ := service(t, func(c *Config) { c.Metadata = stubMeta{err: errors.New("gate unreachable")} })
	ctx := context.WithValue(context.Background(), peerKey{}, []string{"ns/weftplane/sa/operator"})
	_, err := svc.Refresh(ctx, refreshReq("c/ns/name", testDigest))
	wantCode(t, err, connect.CodeFailedPrecondition)
}
