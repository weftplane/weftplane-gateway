package a2a

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
)

type fakeValidator struct {
	origin *Origin
	err    error
}

func (f *fakeValidator) ValidateOrigin(context.Context, string) (*Origin, error) {
	return f.origin, f.err
}

type memSink struct{ recs []metering.Record }

func (m *memSink) Send(_ context.Context, batch []metering.Record) error {
	m.recs = append(m.recs, batch...)
	return nil
}

const originDigest = "sha256:origin"

func originDoc() *policy.Document {
	return &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: originDigest,
		A2A: policy.A2A{
			MaxHops: 2,
			Peers:   []policy.A2APeer{{Workspace: "ws", Release: "peer-rel", Digest: "sha256:peer"}},
		},
	}
}

type harness struct {
	proxy    *Proxy
	met      *metering.Emitter
	sink     *memSink
	budgets  *budget.Engine
	peer     *httptest.Server
	codec    *lease.OriginCodec
	hits     int
	lastHops string
	lastReq  *http.Request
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

func testOrigin() *Origin {
	return &Origin{
		ReleaseRef: "c/ns/origin", ReleaseDigest: originDigest, WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
		Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "origin", Digest: originDigest},
	}
}

func newHarness(t *testing.T, usageHeaders bool) *harness {
	t.Helper()
	h := &harness{sink: &memSink{}}
	h.peer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits++
		h.lastHops = r.Header.Get(HopHeader)
		h.lastReq = r.Clone(r.Context())
		if usageHeaders {
			w.Header().Set(UsageInHeader, "100")
			w.Header().Set(UsageOutHeader, "50")
		}
		_, _ = w.Write([]byte(`{"task":"done"}`))
	}))
	t.Cleanup(h.peer.Close)

	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return originDoc(), nil
	}))
	met := metering.New(h.sink, metering.Options{BatchSize: 1})
	bud := budget.NewEngine(budget.NoopStore{})
	h.codec = testOriginCodec(t)
	h.proxy = New(Deps{
		Policies:    pol,
		Validator:   &fakeValidator{origin: testOrigin()},
		Budgets:     bud,
		PlainClient: h.peer.Client(),
		Meter:       met,
		Origins:     h.codec,
	})
	h.met = met
	h.budgets = bud
	return h
}

func fwd(target string, inCluster bool) *Forward {
	return &Forward{
		RequestID: "r1", TraceID: "tr",
		OriginToken: "lease-token",
		Peer:        policy.A2APeer{Workspace: "ws", Release: "peer-rel", Digest: "sha256:peer"},
		Hops:        0,
		Scopes:      []budget.ScopeCap{{Scope: "release/c/ns/origin", Window: budget.WindowRun, Cap: 1_000_000}},
		TargetURL:   target, TargetInCluster: inCluster,
		Body: []byte(`{"task":"go"}`),
	}
}

func TestForwardCarriesPeerCredentialAndSignedOriginContext(t *testing.T) {
	h := newHarness(t, false)
	if _, _, err := h.proxy.Forward(context.Background(), fwd(h.peer.URL, true)); err != nil {
		t.Fatal(err)
	}
	if got := h.lastReq.Header.Get("Authorization"); got != "Bearer lease-token" {
		t.Errorf("peer Authorization = %q, want forwarded origin lease", got)
	}
	if got := h.lastReq.Header.Get(OriginDigestHeader); got != originDigest {
		t.Errorf("origin digest header = %q", got)
	}
	if got := h.lastReq.Header.Get(OriginLeaseHeader); got != "l1" {
		t.Errorf("origin lease header = %q", got)
	}
	if got := h.lastReq.Header.Get(PeerWorkspaceHeader); got != "ws" {
		t.Errorf("peer workspace header = %q, want ws", got)
	}
	if got := h.lastReq.Header.Get(PeerReleaseHeader); got != "peer-rel" {
		t.Errorf("peer release header = %q, want peer-rel", got)
	}
	if got := h.lastReq.Header.Get(PeerDigestHeader); got != "sha256:peer" {
		t.Errorf("peer digest header = %q, want sha256:peer", got)
	}
	raw := h.lastReq.Header.Get(OriginContextHeader)
	if raw == "" {
		t.Fatal("signed origin context missing")
	}
	claims, err := h.codec.Verify(raw)
	if err != nil {
		t.Fatalf("verify forwarded context: %v", err)
	}
	if claims.OriginLeaseID != "l1" || claims.ReleaseDigest != originDigest || claims.Hops != 1 {
		t.Errorf("forwarded claims = %+v", claims)
	}
}

func TestInboundOriginContextMustMatchLeaseAndHops(t *testing.T) {
	h := newHarness(t, false)
	ctxToken, err := h.codec.Mint(lease.OriginClaims{
		OriginLeaseID: "l1", ReleaseRef: "c/ns/origin", ReleaseDigest: originDigest,
		WorkspaceID: "ws", ProjectID: "pj", Hops: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	f := fwd(h.peer.URL, true)
	f.OriginContext = ctxToken
	f.Hops = 1
	if _, _, err := h.proxy.Forward(context.Background(), f); err != nil {
		t.Fatalf("valid inbound context: %v", err)
	}
	if h.lastHops != "2" {
		t.Errorf("rewritten hop = %q, want 2", h.lastHops)
	}

	f = fwd(h.peer.URL, true)
	f.OriginContext = ctxToken
	f.Hops = 0
	if _, _, err := h.proxy.Forward(context.Background(), f); !errors.Is(err, ErrOriginInvalid) {
		t.Errorf("hop mismatch = %v, want ErrOriginInvalid", err)
	}

	other, err := h.codec.Mint(lease.OriginClaims{
		OriginLeaseID: "l2", ReleaseRef: "c/ns/origin", ReleaseDigest: originDigest,
		WorkspaceID: "ws", ProjectID: "pj", Hops: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	f = fwd(h.peer.URL, true)
	f.OriginContext = other
	f.Hops = 1
	if _, _, err := h.proxy.Forward(context.Background(), f); !errors.Is(err, ErrOriginInvalid) {
		t.Errorf("origin mismatch = %v, want ErrOriginInvalid", err)
	}

	rogue := testOriginCodec(t)
	tampered, err := rogue.Mint(lease.OriginClaims{
		OriginLeaseID: "l1", ReleaseRef: "c/ns/origin", ReleaseDigest: originDigest,
		WorkspaceID: "ws", ProjectID: "pj", Hops: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	f = fwd(h.peer.URL, true)
	f.OriginContext = tampered
	f.Hops = 1
	if _, _, err := h.proxy.Forward(context.Background(), f); !errors.Is(err, ErrOriginInvalid) {
		t.Errorf("rogue signature = %v, want ErrOriginInvalid", err)
	}
}

func TestPolicyPullFailureIsDistinct(t *testing.T) {
	h := newHarness(t, false)
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return nil, errors.New("gate down")
	}))
	h.proxy.deps.Policies = pol
	_, _, err := h.proxy.Forward(context.Background(), fwd(h.peer.URL, true))
	if !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("policy failure = %v, want ErrPolicyUnavailable", err)
	}
	if errors.Is(err, ErrPeerDenied) {
		t.Error("policy failure must not map to peer denial")
	}
	if h.hits != 0 {
		t.Errorf("peer dialed on policy failure: %d", h.hits)
	}
}

func TestOriginBudgetScopesAssembleFromPolicy(t *testing.T) {
	h := newHarness(t, true)
	doc := originDoc()
	doc.Budget = policy.Budget{PerRunMaxTokens: 1_000_000, PerDayTokens: 5_000_000}
	h.proxy.deps.Policies = policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return doc, nil
	}))
	f := fwd(h.peer.URL, true)
	f.Scopes = nil
	if _, _, err := h.proxy.Forward(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	committed, reserved := h.budgets.Snapshot("release/c/ns/origin", budget.WindowRun, time.Now())
	if committed != 150 || reserved != 0 {
		t.Errorf("policy-assembled run scope committed=%d reserved=%d, want 150/0", committed, reserved)
	}
	_, dayReserved := h.budgets.Snapshot("release/c/ns/origin", budget.WindowDay, time.Now())
	if dayReserved != 0 {
		t.Errorf("day reserved = %d, want 0", dayReserved)
	}
}

func TestOriginMustBeLeaseAnchored(t *testing.T) {
	h := newHarness(t, false)
	h.proxy.deps.Validator = &fakeValidator{err: errors.New("bad token")}
	_, _, err := h.proxy.Forward(context.Background(), fwd(h.peer.URL, true))
	if !errors.Is(err, ErrOriginInvalid) {
		t.Errorf("unvalidatable origin must deny, got %v", err)
	}
	if h.hits != 0 {
		t.Errorf("peer dialed without valid origin: %d", h.hits)
	}
}

func TestPeerAllowlistDefaultDeny(t *testing.T) {
	h := newHarness(t, false)
	f := fwd(h.peer.URL, true)
	f.Peer = policy.A2APeer{Workspace: "ws", Release: "stranger", Digest: "sha256:x"}
	_, _, err := h.proxy.Forward(context.Background(), f)
	if !errors.Is(err, ErrPeerDenied) {
		t.Errorf("unlisted peer must deny, got %v", err)
	}
	if h.hits != 0 {
		t.Errorf("peer dialed despite denial: %d", h.hits)
	}
}

func TestLoopGuardBoundsHops(t *testing.T) {
	h := newHarness(t, false)
	f := fwd(h.peer.URL, true)
	f.Hops = 2 // next hop would be 3 > maxHops 2
	_, _, err := h.proxy.Forward(context.Background(), f)
	if !errors.Is(err, ErrLoopExceeded) {
		t.Errorf("hop bound must enforce, got %v", err)
	}
	// At the bound the forward proceeds and stamps the incremented count.
	f.Hops = 1
	if _, _, err := h.proxy.Forward(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	if h.lastHops != "2" {
		t.Errorf("forwarded hop header = %q, want 2", h.lastHops)
	}
}

func TestForwardAndAttribution(t *testing.T) {
	h := newHarness(t, true)
	resp, attr, err := h.proxy.Forward(context.Background(), fwd(h.peer.URL, true))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != `{"task":"done"}` {
		t.Errorf("body = %s", body)
	}
	if !attr.Reported || attr.TokensIn != 100 || attr.TokensOut != 50 {
		t.Errorf("attribution = %+v", attr)
	}
	if err := h.met.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.sink.recs) != 1 {
		t.Fatalf("records = %d", len(h.sink.recs))
	}
	rec := h.sink.recs[0]
	if rec.Class != metering.ClassA2A || rec.TokensIn != 100 || rec.TokensOut != 50 {
		t.Errorf("record = class %s in %d out %d", rec.Class, rec.TokensIn, rec.TokensOut)
	}
	// Attribution rides the ORIGIN release identity.
	if rec.Release.Name != "origin" || rec.LeaseID != "l1" {
		t.Errorf("record attributed to %+v lease %s, want origin", rec.Release, rec.LeaseID)
	}
}

func TestNonInClusterHTTPSOnly(t *testing.T) {
	h := newHarness(t, false)
	f := fwd("http://peer.example/v1/a2a", false)
	_, _, err := h.proxy.Forward(context.Background(), f)
	if !errors.Is(err, ErrBadTarget) {
		t.Errorf("plain-http peer must refuse, got %v", err)
	}
}

func TestHopCountCannotGoNegativeOrOverflow(t *testing.T) {
	h := newHarness(t, false)
	f := fwd(h.peer.URL, true)
	f.Hops = -1
	if _, _, err := h.proxy.Forward(context.Background(), f); !errors.Is(err, ErrLoopExceeded) {
		t.Errorf("negative hops must deny (an endless decrementing chain), got %v", err)
	}
	f.Hops = math.MaxInt64
	if _, _, err := h.proxy.Forward(context.Background(), f); !errors.Is(err, ErrLoopExceeded) {
		t.Errorf("overflowing hops must deny (wrap would pass a post-increment check), got %v", err)
	}
	if h.hits != 0 {
		t.Errorf("peer dialed despite hop denial: %d", h.hits)
	}
}

func TestOriginBudgetDeniedPreForward(t *testing.T) {
	h := newHarness(t, false)
	f := fwd(h.peer.URL, true)
	f.Scopes = []budget.ScopeCap{{Scope: "release/c/ns/origin", Window: budget.WindowRun, Cap: 10}}
	f.Body = bytes.Repeat([]byte("x"), 4096) // estimate ~4.7k tokens >> cap
	_, _, err := h.proxy.Forward(context.Background(), f)
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("budget denial expected, got %v", err)
	}
	var denial budget.Denial
	if !errors.As(err, &denial) || denial.Scope != "release/c/ns/origin" {
		t.Errorf("denial details missing: %v (%v)", denial, err)
	}
	if h.hits != 0 {
		t.Errorf("peer dialed despite pre-forward budget denial: %d", h.hits)
	}
}

func TestOriginBudgetReconcilesReportedUsage(t *testing.T) {
	h := newHarness(t, true) // peer reports 100 in / 50 out
	f := fwd(h.peer.URL, true)
	if _, _, err := h.proxy.Forward(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	committed, reserved := h.budgets.Snapshot("release/c/ns/origin", budget.WindowRun, time.Now())
	if committed != 150 || reserved != 0 {
		t.Errorf("after reconcile committed=%d reserved=%d, want 150/0 (meter==bill)", committed, reserved)
	}
}

func TestOriginBudgetReleasedWhenUnreported(t *testing.T) {
	h := newHarness(t, false) // no usage headers: unbilled
	f := fwd(h.peer.URL, true)
	if _, _, err := h.proxy.Forward(context.Background(), f); err != nil {
		t.Fatal(err)
	}
	committed, reserved := h.budgets.Snapshot("release/c/ns/origin", budget.WindowRun, time.Now())
	if committed != 0 || reserved != 0 {
		t.Errorf("after release committed=%d reserved=%d, want 0/0", committed, reserved)
	}
}
