package a2a

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/budget"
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
	hits     int
	lastHops string
}

func newHarness(t *testing.T, usageHeaders bool) *harness {
	t.Helper()
	h := &harness{sink: &memSink{}}
	h.peer = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.hits++
		h.lastHops = r.Header.Get(HopHeader)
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
	h.proxy = New(Deps{
		Policies:    pol,
		Validator:   &fakeValidator{origin: &Origin{ReleaseDigest: originDigest, WorkspaceID: "ws", LeaseID: "l1", Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "origin", Digest: originDigest}}},
		Budgets:     bud,
		PlainClient: h.peer.Client(),
		Meter:       met,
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
