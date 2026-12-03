package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/outbox"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/router"
)

// fakeIdem is an in-memory IdempotencyStore: keys move in-flight →
// settled, with fault injection on each phase.
type fakeIdem struct {
	inflight                    map[string][]byte // keyHash → requestHash
	settled                     map[string]fakeSettled
	errClaim                    error
	claims, completes, releases int
}

type fakeSettled struct {
	reqHash     []byte
	replay      outbox.Replay
	contentType string
}

func newFakeIdem() *fakeIdem {
	return &fakeIdem{inflight: map[string][]byte{}, settled: map[string]fakeSettled{}}
}

func (f *fakeIdem) ClaimIdempotent(_ context.Context, keyHash, requestHash []byte, _ string) (*outbox.Replay, error) {
	f.claims++
	if f.errClaim != nil {
		return nil, f.errClaim
	}
	k := string(keyHash)
	if held, ok := f.inflight[k]; ok {
		if string(held) != string(requestHash) {
			return nil, outbox.ErrKeyReuse
		}
		return nil, outbox.ErrInFlight
	}
	if st, ok := f.settled[k]; ok {
		if string(st.reqHash) != string(requestHash) {
			return nil, outbox.ErrKeyReuse
		}
		r := st.replay
		return &r, nil
	}
	f.inflight[k] = requestHash
	return nil, nil
}

func (f *fakeIdem) CompleteIdempotent(_ context.Context, keyHash []byte, status int, body []byte, contentType string) error {
	f.completes++
	k := string(keyHash)
	f.settled[k] = fakeSettled{reqHash: f.inflight[k], replay: outbox.Replay{Status: status, Body: body, ContentType: contentType}}
	delete(f.inflight, k)
	return nil
}

func (f *fakeIdem) ReleaseIdempotent(_ context.Context, keyHash []byte) error {
	f.releases++
	delete(f.inflight, string(keyHash))
	return nil
}

// idemHarness is the standard fixture with the durable dedup wired: both
// adapters registered, `primary` routed, `idem == nil` exercises the
// no-Postgres posture (header accepted, uninterpreted).
func idemHarness(t *testing.T, idem *fakeIdem, primary string) *Server {
	t.Helper()
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	reg.Register(&fakeAdapter{name: "ok-a"})
	reg.Register(&fakeAdapter{name: "fail-a"})
	reg.Register(&fakeAdapter{name: "big-a", body: []byte(strings.Repeat("x", 200))})
	reg.Register(&fakeAdapter{name: "stream-a", stream: [][]byte{[]byte(`{"delta":"x"}`), []byte(`{"u_in":10,"u_out":5}`)}})
	met := metering.New(&memSink{}, metering.Options{BatchSize: 1})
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
		Release:   metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
		Audiences: []string{lease.AudiencePrefix + "model", lease.AudiencePrefix + "mcp", lease.AudiencePrefix + "a2a"},
	}
	cfg := Config{Router: rt, Resolver: staticResolver{lease}}
	if idem != nil {
		cfg.Idempotency = idem
	}
	return New(cfg)
}

const idemBody = `{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":10}`

func idemRequest(body, key string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer t")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	return req
}

func TestIdempotencyReplaysWithoutSecondProviderCall(t *testing.T) {
	idem := newFakeIdem()
	srv := idemHarness(t, idem, "ok-a")

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusOK || w.Body.String() != `{"u_in":10,"u_out":5}` {
		t.Fatalf("first: code = %d body %s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusOK || w.Body.String() != `{"u_in":10,"u_out":5}` {
		t.Fatalf("replay: code = %d body %s", w.Code, w.Body.String())
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("replay content type = %s", w.Header().Get("Content-Type"))
	}
	if idem.claims != 2 || idem.completes != 1 {
		t.Errorf("claims = %d completes = %d", idem.claims, idem.completes)
	}
}

func TestIdempotencyKeyMismatchRefused(t *testing.T) {
	idem := newFakeIdem()
	srv := idemHarness(t, idem, "ok-a")

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusOK {
		t.Fatalf("first: code = %d body %s", w.Code, w.Body.String())
	}

	other := `{"model":"m-a","messages":[{"role":"user","content":"different"}],"maxTokens":10}`
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(other, "k1"))
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("code = %d, want 422 (body %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"idempotency-key-reuse") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
}

func TestIdempotencyInFlightConflict(t *testing.T) {
	idem := newFakeIdem()
	srv := idemHarness(t, idem, "ok-a")

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusOK {
		t.Fatalf("first: code = %d body %s", w.Code, w.Body.String())
	}
	// Rewind the settlement: the key is claimed but not settled, so a
	// same-key retry conflicts instead of replaying.
	var keyHash string
	for k := range idem.settled {
		keyHash = k
	}
	if keyHash == "" {
		t.Fatal("no settled key recorded")
	}
	reqHash := sha256.Sum256([]byte(idemBody))
	delete(idem.settled, keyHash)
	idem.inflight[keyHash] = reqHash[:]

	w = httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusConflict {
		t.Fatalf("code = %d, want 409 (body %s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"idempotency-in-flight") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
}

func TestIdempotencyStreamAndKeylessPassThrough(t *testing.T) {
	idem := newFakeIdem()

	// Streaming is outside the dedup scope (§5.1): the key is not claimed.
	srv := idemHarness(t, idem, "stream-a")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(`{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":10,"stream":true}`, "k1"))
	if w.Code != http.StatusOK || !strings.HasPrefix(w.Body.String(), "data: ") {
		t.Fatalf("stream: code = %d body %q", w.Code, w.Body.String())
	}
	if idem.claims != 0 {
		t.Errorf("streaming claimed the key (claims = %d)", idem.claims)
	}

	// No header, no claim (non-streaming primary — the stream fixture
	// always answers with a stream).
	srv = idemHarness(t, idem, "ok-a")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, ""))
	if w.Code != http.StatusOK {
		t.Fatalf("keyless: code = %d body %s", w.Code, w.Body.String())
	}
	if idem.claims != 0 {
		t.Errorf("keyless claimed (claims = %d)", idem.claims)
	}
}

func TestIdempotencyRateLimitRejectionStands(t *testing.T) {
	idem := newFakeIdem()
	srv := idemHarness(t, idem, "ok-a")

	over := `{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":2000000}`
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(over, "k1"))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("code = %d, want 429 (body %s)", w.Code, w.Body.String())
	}
	if idem.releases != 1 {
		t.Fatalf("the 429 claim was not released (releases = %d)", idem.releases)
	}

	// The rejection stands — the same key+body retries fresh
	// (reaching the budget denial again) rather than replaying or 409ing.
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(over, "k1"))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("retry: code = %d, want 429 (body %s)", w.Code, w.Body.String())
	}
	if idem.releases != 2 || idem.completes != 0 {
		t.Errorf("releases = %d completes = %d", idem.releases, idem.completes)
	}
}

func TestIdempotencySettlesNon200Responses(t *testing.T) {
	idem := newFakeIdem()
	srv := idemHarness(t, idem, "fail-a")

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusBadGateway {
		t.Fatalf("first: code = %d body %s", w.Code, w.Body.String())
	}
	first := w.Body.String()

	w = httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusBadGateway || w.Body.String() != first {
		t.Fatalf("replay: code = %d body %s, want 502 %s", w.Code, w.Body.String(), first)
	}
	if ct := w.Header().Get("Content-Type"); ct != "application/problem+json" {
		t.Errorf("replay content type = %s, want the recorded problem+json", ct)
	}
	if idem.completes != 1 {
		t.Errorf("the 502 was not settled (completes = %d)", idem.completes)
	}
}

func TestIdempotencyStoreFailureFailsOpen(t *testing.T) {
	idem := newFakeIdem()
	idem.errClaim = errors.New("pg down")
	srv := idemHarness(t, idem, "ok-a")

	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusOK || w.Body.String() != `{"u_in":10,"u_out":5}` {
		t.Fatalf("fail-open: code = %d body %s", w.Code, w.Body.String())
	}
}

func TestIdempotencyNilStoreAcceptsHeader(t *testing.T) {
	// No Idempotency in Config (no-Postgres posture): the header passes
	// through uninterpreted per the openapi contract.
	srv := idemHarness(t, nil, "ok-a")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
	if w.Code != http.StatusOK {
		t.Fatalf("code = %d body %s", w.Code, w.Body.String())
	}
}

func TestIdempotencyOversizedResponseForfeitsDedup(t *testing.T) {
	idem := newFakeIdem()
	srv := idemHarness(t, idem, "big-a")
	srv.cfg.MaxBodyBytes = 100 // request (~80B) fits; the 200B response does not

	for i := 0; i < 2; i++ {
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, idemRequest(idemBody, "k1"))
		if w.Code != http.StatusOK || w.Body.String() != strings.Repeat("x", 200) {
			t.Fatalf("call %d: code = %d len = %d, want 200 with the full body forwarded", i+1, w.Code, w.Body.Len())
		}
	}
	// Both passes re-executed the claim/release cycle: dedup was
	// forfeited, never a truncated settle and never a replay.
	if idem.releases != 2 || idem.completes != 0 {
		t.Errorf("releases = %d completes = %d, want forfeit on both", idem.releases, idem.completes)
	}
}
