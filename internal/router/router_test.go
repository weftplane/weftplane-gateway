package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/vault"
)

// fakeStream replays scripted chunks then a terminal condition.
type fakeStream struct {
	chunks [][]byte
	i      int
	term   error
	closed bool
}

func (s *fakeStream) Next() ([]byte, error) {
	if s.i < len(s.chunks) {
		c := s.chunks[s.i]
		s.i++
		return c, nil
	}
	if s.term != nil {
		return nil, s.term
	}
	return nil, io.EOF
}

func (s *fakeStream) Close() error { s.closed = true; return nil }

// fakeOutcome is one scripted dial result; past the script end the last
// outcome repeats.
type fakeOutcome struct {
	status int
	body   string
	stream [][]byte // non-nil → streaming response
	serr   error    // terminal stream error after chunks
	err    error    // transport error
}

type fakeAdapter struct {
	name   string
	mu     sync.Mutex
	script []fakeOutcome
	calls  int
	keys   []string
}

func newFake(name string, script ...fakeOutcome) *fakeAdapter {
	return &fakeAdapter{name: name, script: script}
}

func (f *fakeAdapter) Provider() string { return f.name }

func (f *fakeAdapter) Capabilities() adapter.Capabilities {
	return adapter.Capabilities{Streaming: true, UsageInStream: true}
}

func (f *fakeAdapter) Shape(_ context.Context, _ *adapter.NeutralRequest, _ adapter.ModelRef, _ bool) (*adapter.Request, error) {
	return &adapter.Request{Method: "POST", URL: "https://" + f.name + ".test/v1"}, nil
}

func (f *fakeAdapter) ShapePassthrough(_ context.Context, _, _ string, _ []byte, _ bool) (*adapter.Request, error) {
	return &adapter.Request{Method: "POST", URL: "https://" + f.name + ".test/v1"}, nil
}

func (f *fakeAdapter) ParsePassthrough(body []byte) (*adapter.NeutralRequest, error) {
	var w struct {
		Model     string `json:"model"`
		MaxTokens int64  `json:"max_tokens"`
	}
	if err := json.Unmarshal(body, &w); err != nil {
		return nil, err
	}
	return &adapter.NeutralRequest{
		Model: w.Model, MaxTokens: int(w.MaxTokens),
		Messages: []adapter.Message{{Role: "user", Text: "passthrough"}},
	}, nil
}

func (f *fakeAdapter) Dial(_ context.Context, _ *adapter.Request, key string) (*adapter.Response, error) {
	f.mu.Lock()
	i := f.calls
	f.calls++
	f.keys = append(f.keys, key)
	oc := f.script[len(f.script)-1]
	if i < len(f.script) {
		oc = f.script[i]
	}
	f.mu.Unlock()
	if oc.err != nil {
		return nil, oc.err
	}
	if oc.stream != nil {
		return &adapter.Response{StatusCode: oc.status, Stream: &fakeStream{chunks: oc.stream, term: oc.serr}}, nil
	}
	return &adapter.Response{StatusCode: oc.status, Body: []byte(oc.body)}, nil
}

func (f *fakeAdapter) ParseUsage(body []byte) (adapter.Usage, bool) {
	return parseFakeUsage(body)
}

func (f *fakeAdapter) ParseStreamUsage(data []byte) (adapter.Usage, bool) {
	return parseFakeUsage(data)
}

func (f *fakeAdapter) CostBasis(adapter.Usage, adapter.ModelRef, adapter.PriceTable) (adapter.CostBasis, error) {
	return adapter.CostBasis{}, errors.New("no tables in tests")
}

func parseFakeUsage(body []byte) (adapter.Usage, bool) {
	var w struct {
		UIn  int64 `json:"u_in"`
		UOut int64 `json:"u_out"`
	}
	if err := json.Unmarshal(body, &w); err != nil || (w.UIn == 0 && w.UOut == 0) {
		return adapter.Usage{}, false
	}
	return adapter.Usage{TokensIn: w.UIn, TokensOut: w.UOut, Source: adapter.UsageProviderReported}, true
}

type staticKeys struct {
	unavailable bool
}

func (s *staticKeys) Key(_ context.Context, _, provider string) (string, error) {
	if s.unavailable {
		return "", fmt.Errorf("%w: none for %s", vault.ErrUnavailable, provider)
	}
	return "key-" + provider, nil
}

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

type decisionRecorder struct {
	mu sync.Mutex
	ds []Decision
}

func (d *decisionRecorder) Record(_ context.Context, dec Decision) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ds = append(d.ds, dec)
}

type harness struct {
	rt     *Router
	budg   *budget.Engine
	met    *metering.Emitter
	sink   *memSink
	decs   *decisionRecorder
	keys   *staticKeys
	digest string
}

func docFor(digest string, primary policy.Candidate, fallbacks ...policy.Candidate) *policy.Document {
	return &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Routing:       policy.Routing{Mode: "gateway", Primary: &primary, Fallbacks: fallbacks},
		Budget:        policy.Budget{PerRunMaxTokens: 100_000, PerDayTokens: 1_000_000},
	}
}

func newHarness(t *testing.T, doc *policy.Document, adapters ...adapter.Adapter) *harness {
	t.Helper()
	if doc == nil {
		doc = docFor("sha256:t",
			policy.Candidate{Provider: "fake-a", Model: "m-a"},
			policy.Candidate{Provider: "fake-b", Model: "m-b"})
	}
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	for _, a := range adapters {
		reg.Register(a)
	}
	h := &harness{
		sink:   &memSink{},
		decs:   &decisionRecorder{},
		keys:   &staticKeys{},
		digest: "sha256:t",
	}
	h.met = metering.New(h.sink, metering.Options{BatchSize: 1})
	h.budg = budget.NewEngine(budget.NoopStore{})
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return doc, nil
	}))
	h.rt = New(Deps{
		Registry: reg, Policies: pol, Budgets: h.budg,
		Keys: h.keys, Meter: h.met, Decisions: h.decs,
	})
	h.rt.SetSleeper(func(context.Context, time.Duration) bool { return true }) // instant retries
	return h
}

func (h *harness) record(t *testing.T) metering.Record {
	t.Helper()
	if err := h.met.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(h.sink.recs) == 0 {
		t.Fatal("no metering record emitted")
	}
	return h.sink.recs[len(h.sink.recs)-1]
}

func testReq(digest string, infer *adapter.NeutralRequest) *Request {
	return &Request{
		RequestID: "req-1", TraceID: "tr-1",
		ReleaseRef: "c/ns/name", ReleaseDigest: digest,
		WorkspaceID: "ws", ProjectID: "pj", LeaseID: "lease-1",
		Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "name", Digest: digest},
		Infer:   infer,
	}
}

func inferReq(model string) *adapter.NeutralRequest {
	return &adapter.NeutralRequest{
		Model: model, MaxTokens: 10,
		Messages: []adapter.Message{{Role: "user", Text: "hi"}},
	}
}

func TestRouteSuccessNoFailover(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 200, body: `{"u_in":100,"u_out":50}`})
	b := newFake("fake-b")
	h := newHarness(t, nil, a, b)

	out, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Response.StatusCode != 200 || out.Failover {
		t.Errorf("unexpected result: status=%d failover=%v", out.Response.StatusCode, out.Failover)
	}
	if out.Usage.TokensIn != 100 || out.Usage.TokensOut != 50 || out.Usage.Source != adapter.UsageProviderReported {
		t.Errorf("usage = %+v", out.Usage)
	}
	if b.calls != 0 {
		t.Errorf("fallback dialed without cause: %d", b.calls)
	}
	rec := h.record(t)
	if rec.TokensIn != 100 || rec.TokensOut != 50 || rec.Provider != "fake-a" {
		t.Errorf("record = in %d out %d provider %s", rec.TokensIn, rec.TokensOut, rec.Provider)
	}
	if rec.Enforcement.Mode != "gateway" || rec.Enforcement.Failover {
		t.Errorf("enforcement = %+v", rec.Enforcement)
	}
	committed, reserved := h.budg.Snapshot("release/c/ns/name", budget.WindowRun, time.Now())
	if committed != 150 || reserved != 0 {
		t.Errorf("budget after reconcile: committed=%d reserved=%d", committed, reserved)
	}
}

func TestFailoverOn5xxCrossCandidate(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 500})
	b := newFake("fake-b", fakeOutcome{status: 200, body: `{"u_in":30,"u_out":20}`})
	h := newHarness(t, nil, a, b)

	out, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Failover || a.calls != 3 || b.calls != 1 {
		t.Errorf("failover shape wrong: a=%d b=%d failover=%v", a.calls, b.calls, out.Failover)
	}
	if len(out.Attempts) != 4 {
		t.Fatalf("attempts = %d, want 3 failed + 1 ok", len(out.Attempts))
	}
	rec := h.record(t)
	if rec.TokensIn != 30 || rec.TokensOut != 20 || rec.Provider != "fake-b" || !rec.Enforcement.Failover {
		t.Errorf("record after failover = %+v provider %s", rec.Enforcement, rec.Provider)
	}
	if len(rec.Attempts) != 4 {
		t.Errorf("record attempts = %d", len(rec.Attempts))
	}
}

func TestRetryThenSuccessSameProvider(t *testing.T) {
	a := newFake("fake-a",
		fakeOutcome{status: 500},
		fakeOutcome{status: 500},
		fakeOutcome{status: 200, body: `{"u_in":100,"u_out":50}`})
	b := newFake("fake-b")
	h := newHarness(t, nil, a, b)

	out, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out.Failover || a.calls != 3 || b.calls != 0 {
		t.Errorf("retry shape wrong: a=%d b=%d failover=%v", a.calls, b.calls, out.Failover)
	}
	if out.Usage.TokensIn != 100 || len(out.Attempts) != 3 {
		t.Errorf("usage/attempts wrong: %+v %d", out.Usage, len(out.Attempts))
	}
}

func TestNoFailoverOn4xx(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 400, body: `{"error":"bad"}`})
	b := newFake("fake-b")
	h := newHarness(t, nil, a, b)

	_, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if err == nil || !strings.Contains(err.Error(), "rejected the request") {
		t.Fatalf("4xx must fail visibly sanitized, got %v", err)
	}
	if b.calls != 0 {
		t.Errorf("4xx must never fail over, b dialed %d", b.calls)
	}
}

func TestConstraintRefusedFallbackFailsClosed(t *testing.T) {
	doc := docFor("sha256:t", policy.Candidate{Provider: "fake-a", Model: "m-a"},
		policy.Candidate{Provider: "fake-b", Model: "m-b"})
	doc.Constraints.DataResidency.Providers = []string{"fake-a"}
	a := newFake("fake-a", fakeOutcome{status: 500})
	b := newFake("fake-b")
	h := newHarness(t, doc, a, b)

	_, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if err == nil {
		t.Fatal("expected provider-unavailable")
	}
	if b.calls != 0 {
		t.Errorf("S2.4: constrained-out fallback must never dial, b=%d", b.calls)
	}
	found := false
	for _, d := range h.decs.ds {
		if d.Reason == "s2.4-candidate-refused" {
			found = true
		}
	}
	if !found {
		t.Error("constraint refusal must be recorded, never silent")
	}
}

func TestBudgetDenialPreDial(t *testing.T) {
	doc := docFor("sha256:t", policy.Candidate{Provider: "fake-a", Model: "m-a"})
	doc.Budget.PerRunMaxTokens = 10 // estimate ~19 for the test request
	a := newFake("fake-a")
	h := newHarness(t, doc, a)

	_, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("want budget-exceeded, got %v", err)
	}
	var denial budget.Denial
	if !errors.As(err, &denial) || denial.Scope != "release/c/ns/name" {
		t.Errorf("denial details missing: %v", denial)
	}
	if a.calls != 0 {
		t.Errorf("denial must precede any dial, a=%d", a.calls)
	}
	found := false
	for _, d := range h.decs.ds {
		if d.Reason == "budget-exceeded" {
			found = true
		}
	}
	if !found {
		t.Error("budget denial must be recorded")
	}
	if got := h.budg.DeniedExceeded(); got != 1 {
		t.Errorf("denied exceeded = %d, want 1", got)
	}
	if got := h.budg.AcceptedReservations(); got != 0 {
		t.Errorf("accepted = %d, want 0", got)
	}
}

func TestPolicyUnavailableFailsClosed(t *testing.T) {
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	pol := policy.NewCache(policy.FetcherFunc(func(_ context.Context, _ string) (*policy.Document, error) {
		return nil, errors.New("gate down")
	}))
	rt := New(Deps{Registry: reg, Policies: pol, Budgets: budget.NewEngine(budget.NoopStore{}), Keys: &staticKeys{}})
	_, err := rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("want policy-unavailable, got %v", err)
	}
}

func TestModelNotAllowed(t *testing.T) {
	a := newFake("fake-a")
	h := newHarness(t, nil, a)
	_, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-x")), nil)
	if !errors.Is(err, ErrModelNotAllowed) {
		t.Fatalf("want model-not-allowed, got %v", err)
	}
	if a.calls != 0 {
		t.Errorf("unrouted model must not dial, a=%d", a.calls)
	}
}

func TestGatewayProviderResolvesByModelFamily(t *testing.T) {
	// D10: a sandbox doc carries the definition's modelProfile verbatim —
	// provider "Gateway" is the platform pseudo-provider whose upstream
	// resolution is the Gateway's own, by model family. The resolved name
	// is what rides the candidate into the registry and the meter.
	for model, want := range map[string]struct {
		provider string
		ok       bool
	}{
		"claude-haiku-5-5":  {adapter.ProviderAnthropic, true},
		"claude-sonnet-4-5": {adapter.ProviderAnthropic, true},
		"gpt-5-mini":        {adapter.ProviderOpenAI, true},
		"mystery-1":         {"", false},
		"":                  {"", false},
	} {
		got, ok := gatewayProviderFor(model)
		if ok != want.ok || got != want.provider {
			t.Errorf("gatewayProviderFor(%q) = %q,%v want %q,%v", model, got, ok, want.provider, want.ok)
		}
	}
}

func TestGatewayProviderUnmappedModelRefuses(t *testing.T) {
	h := newHarness(t, docFor("sha256:t",
		policy.Candidate{Provider: policy.GatewayProvider, Model: "mystery-1"}))

	_, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("mystery-1")), nil)
	if !errors.Is(err, ErrNoCandidates) {
		t.Fatalf("want ErrNoCandidates for an unmapped family, got %v", err)
	}
}

func TestStreamFailoverBeforeFirstToken(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 200, stream: [][]byte{}, serr: errors.New("boom")})
	b := newFake("fake-b", fakeOutcome{status: 200, stream: [][]byte{[]byte(`{"delta":"x"}`), []byte(`{"u_in":100,"u_out":50}`)}})
	h := newHarness(t, nil, a, b)
	sk := &testSink{}

	out, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), sk)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Failover || b.calls == 0 {
		t.Errorf("pre-token stream failure must fail over: failover=%v b=%d", out.Failover, b.calls)
	}
	if len(sk.chunks) != 2 {
		t.Errorf("sink chunks = %d", len(sk.chunks))
	}
	if out.Usage.TokensIn != 100 || out.Usage.Source != adapter.UsageProviderReported {
		t.Errorf("streamed usage = %+v", out.Usage)
	}
}

func TestStreamFailureAfterFirstTokenIsFinal(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 200, stream: [][]byte{[]byte(`{"delta":"x"}`)}, serr: errors.New("boom")})
	b := newFake("fake-b")
	h := newHarness(t, nil, a, b)
	sk := &testSink{}

	_, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), sk)
	if err == nil || !strings.Contains(err.Error(), "after first token") {
		t.Fatalf("want post-first-token failure, got %v", err)
	}
	if b.calls != 0 {
		t.Errorf("failover after first token forbidden, b=%d", b.calls)
	}
	if len(sk.chunks) != 1 {
		t.Errorf("delivered chunks = %d", len(sk.chunks))
	}
	h.record(t) // a delivered-then-failed stream still emits its record
}

func TestPassthroughCrossShapeFailoverShape(t *testing.T) {
	// Primary routes to fake-b while the body is fake-a shaped: the body
	// must be parsed into the IR and shaped for fake-b (§5.2 matrix).
	doc := docFor("sha256:t", policy.Candidate{Provider: "fake-b", Model: "m-b"})
	doc.Constraints.ModelAllowlist = []string{"m-b"} // body models allowlist-checked
	a := newFake("fake-a")
	b := newFake("fake-b", fakeOutcome{status: 200, body: `{"u_in":7,"u_out":3}`})
	h := newHarness(t, doc, a, b)

	preq := testReq("sha256:t", nil)
	preq.Passthrough = &Passthrough{Provider: "fake-a", Path: "v1/messages", Body: []byte(`{"model":"m-b","max_tokens":5}`)}
	out, err := h.rt.Route(context.Background(), preq, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.calls != 0 || b.calls != 1 {
		t.Errorf("cross-shape routing wrong: a=%d b=%d", a.calls, b.calls)
	}
	if out.Usage.TokensIn != 7 {
		t.Errorf("usage = %+v", out.Usage)
	}
}

func TestKeyUnavailableFailsOverWithoutBreakerTrip(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 200, body: `{}`})
	b := newFake("fake-b", fakeOutcome{status: 200, body: `{}`})
	h := newHarness(t, nil, a, b)
	h.keys.unavailable = true

	_, err := h.rt.Route(context.Background(), testReq("sha256:t", inferReq("m-a")), nil)
	if !errors.Is(err, ErrKeyUnavailable) {
		t.Fatalf("want key-unavailable, got %v", err)
	}
	// One attempt per provider (a retry cannot fix a missing key), and no
	// breaker trip: missing keys are workspace state, not provider health.
	if len(h.rt.breakers.m) != 0 {
		t.Errorf("breakers tripped on key errors: %v", h.rt.breakers.m)
	}
}

func TestBreakerSkipsFailedProvider(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 500})
	b := newFake("fake-b", fakeOutcome{status: 200, body: `{"u_in":1,"u_out":1}`})
	h := newHarness(t, nil, a, b)
	ctx := context.Background()

	// Two routes exhaust the retry budget (3 dials each) and trip the
	// breaker on the 5th consecutive failure.
	for i := 0; i < 2; i++ {
		_, _ = h.rt.Route(ctx, testReq("sha256:t", inferReq("m-a")), nil)
	}
	if a.calls != 6 {
		t.Fatalf("expected 6 dials across 2 routes, got %d", a.calls)
	}
	out, err := h.rt.Route(ctx, testReq("sha256:t", inferReq("m-a")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.calls != 6 {
		t.Errorf("open breaker must skip dialing, a=%d", a.calls)
	}
	if out.Attempts[0].Status != "skipped_breaker_open" {
		t.Errorf("skip must be recorded, got %s", out.Attempts[0].Status)
	}
}

func TestBreakerLifecycle(t *testing.T) {
	b := NewBreakers()
	k := breakerKeyOf(Candidate{Provider: "p", Region: "r"})
	other := breakerKeyOf(Candidate{Provider: "q", Region: "r"})
	for i := 0; i < 4; i++ {
		b.Record(k, false)
	}
	if b.Open(k) {
		t.Error("breaker must stay closed below threshold")
	}
	b.Record(k, false)
	if !b.Open(k) {
		t.Error("breaker must open at 5 consecutive failures")
	}
	if b.Open(other) {
		t.Error("breakers are per (provider, region)")
	}
	b.SetClock(func() time.Time { return time.Now().Add(31 * time.Second) })
	if b.Open(k) {
		t.Error("half-open probe must be allowed after cooldown")
	}
	if !b.Open(k) {
		t.Error("exactly one probe: concurrent callers blocked while probing")
	}
	b.Record(k, true)
	if b.Open(k) {
		t.Error("probe success must close the circuit")
	}
}

func TestConcurrencyGuard(t *testing.T) {
	g := NewConcurrencyGuard()
	done, err := g.Acquire("r", "w", 1, 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Acquire("r", "w", 1, 10); err == nil {
		t.Fatal("release cap must reject")
	}
	done()
	if _, err := g.Acquire("r", "w", 1, 10); err != nil {
		t.Fatalf("released slot must be reacquirable: %v", err)
	}
}

func TestConcurrencyRateLimitCountsDenial(t *testing.T) {
	a := newFake("fake-a", fakeOutcome{status: 200, body: `{"u_in":1,"u_out":1}`})
	h := newHarness(t, nil, a)
	g := NewConcurrencyGuard()
	h.rt.deps.Concurrency = g
	req := testReq("sha256:t", inferReq("m-a"))
	req.ConcurrencyReleaseCap = 1
	req.ConcurrencyWorkspaceCap = 1
	done, err := g.Acquire(req.ReleaseRef, req.WorkspaceID, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer done()

	if _, err := h.rt.Route(context.Background(), req, nil); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("want rate-limited, got %v", err)
	}
	if got := h.budg.DeniedRateLimited(); got != 1 {
		t.Errorf("denied rate limited = %d, want 1", got)
	}
	if got := h.budg.AcceptedReservations(); got != 0 {
		t.Errorf("accepted = %d, want 0", got)
	}
	if a.calls != 0 {
		t.Errorf("rate-limited request must not dial, a=%d", a.calls)
	}
}

func TestBackoffJitterBounds(t *testing.T) {
	for i := 0; i < 100; i++ {
		if d := backoff(1); d < 900*time.Millisecond || d > 1100*time.Millisecond {
			t.Fatalf("backoff(1) = %v outside 1s±10%%", d)
		}
		if d := backoff(2); d < 3600*time.Millisecond || d > 4400*time.Millisecond {
			t.Fatalf("backoff(2) = %v outside 4s±10%%", d)
		}
	}
}

// testSink records delivered chunks.
type testSink struct {
	mu     sync.Mutex
	chunks []string
}

func (s *testSink) WriteChunk(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.chunks = append(s.chunks, string(data))
	return nil
}
