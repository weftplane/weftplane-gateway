package server

// §5.5 run-budget scopes at the infer dial: the lease token carries no
// scopes, so a run-lease request resolves its budget from the gateway's
// run registry at dial time (the registry is the single clamp
// authority). A registered run clamps the reserve; an unknown or closed
// run fails closed (429 budget-unavailable); non-run leases proceed
// scopeless under the document's own caps, as before.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/router"
)

func runLeaseHarness(t *testing.T, runs *budget.RunBudgets, runID string) harnessT {
	t.Helper()
	reg := adapter.NewRegistry(adapter.RegistryConfig{})
	ok := &fakeAdapter{name: "ok-a"}
	reg.Register(ok)
	sink := &memSink{}
	met := metering.New(sink, metering.Options{BatchSize: 1})

	doc := &policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseDigest: digest,
		Routing: policy.Routing{
			Mode:    "gateway",
			Primary: &policy.Candidate{Provider: "ok-a", Model: "m-a"},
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

	l := &Lease{
		ReleaseRef: "c/ns/rel", ReleaseDigest: digest,
		WorkspaceID: "ws", ProjectID: "pj", LeaseID: "l1",
		RunID:   runID,
		Release: metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: digest},
		Audiences: []string{
			lease.AudiencePrefix + "model",
			lease.AudiencePrefix + "mcp",
			lease.AudiencePrefix + "a2a",
		},
	}
	srv := New(Config{
		Router:   rt,
		Resolver: staticResolver{l},
		Runs:     runs,
	})
	return harnessT{srv: srv, ad: ok, met: met}
}

func postInferMaxTokens(h harnessT, maxTokens int) *httptest.ResponseRecorder {
	body := `{"model":"m-a","messages":[{"role":"user","content":"hi"}],"maxTokens":` + strconv.Itoa(maxTokens) + `}`
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/infer", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer token-1")
	h.srv.ServeHTTP(w, req)
	return w
}

func TestRunLeaseInferReservesAgainstRegisteredRun(t *testing.T) {
	runs := budget.NewRunBudgets()
	if err := runs.RegisterRun("8f3ac2", 1_000, 0); err != nil {
		t.Fatal(err)
	}
	h := runLeaseHarness(t, runs, "8f3ac2")

	// Within the run cap (the doc cap is 1M — only the registry's 1k
	// explains a denial here).
	if w := postInferMaxTokens(h, 500); w.Code != http.StatusOK {
		t.Fatalf("within-cap code = %d: %s", w.Code, w.Body.String())
	}
	w := postInferMaxTokens(h, 2_000)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("over-cap code = %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"budget-exceeded") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
}

func TestRunLeaseInferUnknownRunFailsClosed(t *testing.T) {
	runs := budget.NewRunBudgets()
	h := runLeaseHarness(t, runs, "8f3ac2") // never registered

	w := postInferMaxTokens(h, 10)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("code = %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), ProblemTypePrefix+"budget-unavailable") {
		t.Errorf("problem type missing: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "not resolvable") {
		t.Errorf("detail missing: %s", w.Body.String())
	}
}

func TestRunScopesSkipsNonRunLeases(t *testing.T) {
	srv := New(Config{})
	w := httptest.NewRecorder()

	// No run claim: scopeless — the document's caps govern.
	scopes, ok := srv.runScopes(w, &Lease{})
	if !ok || scopes != nil {
		t.Fatalf("scopeless lease = (%v, %v)", scopes, ok)
	}
	// Run claim but no registry wired: scopeless, same rule.
	scopes, ok = srv.runScopes(w, &Lease{RunID: "8f3ac2"})
	if !ok || scopes != nil {
		t.Fatalf("no-registry lease = (%v, %v)", scopes, ok)
	}
	if w.Code != http.StatusOK {
		t.Errorf("problem written for a skip: %d %s", w.Code, w.Body.String())
	}
}
