package server

// Budget register surface tests (§5.5, OQ-studio-04): the studio-class
// credential gate, the deployment ceiling clamp (single clamp
// authority), idempotent replay, and the closed-run refusal.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/exchange"
)

type fakeStudioAuth struct {
	principal string
	err       *exchange.Error
}

func (f fakeStudioAuth) AuthenticateStudio(context.Context, string) (string, *exchange.Error) {
	if f.err != nil {
		return "", f.err
	}
	return f.principal, nil
}

func registerHarness(auth StudioAuthenticator, runs *budget.RunBudgets, tokens, cost int64) *Server {
	return New(Config{
		StudioAuth:              auth,
		Runs:                    runs,
		BudgetCeilingTokens:     tokens,
		BudgetCeilingCostMicros: cost,
	})
}

func postRegister(t *testing.T, srv *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/budgets/register", strings.NewReader(body)))
	return w
}

const registerBody = `{"credential":"tok","runId":"8f3ac2","tokenCap":1000,"costCapMicros":5000}`

func TestBudgetRegisterHappyPathAndReplay(t *testing.T) {
	runs := budget.NewRunBudgets()
	srv := registerHarness(fakeStudioAuth{principal: "system:serviceaccount:studio:studio"}, runs, 0, 0)

	w := postRegister(t, srv, registerBody)
	if w.Code != http.StatusOK {
		t.Fatalf("code = %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["runId"] != "8f3ac2" || resp["tokenCap"] != float64(1000) || resp["costCapMicros"] != float64(5000) {
		t.Fatalf("response = %v", resp)
	}
	scopes, err := runs.Scopes("8f3ac2")
	if err != nil || len(scopes) != 1 || scopes[0].Scope != "run/8f3ac2" || scopes[0].Cap != 1000 {
		t.Fatalf("registry scopes = %+v (err %v)", scopes, err)
	}
	if cost, ok := runs.CostCapMicros("8f3ac2"); !ok || cost != 5000 {
		t.Fatalf("registry cost = %d/%v", cost, ok)
	}

	// A submit retry re-registering the applied caps replays 200.
	if w := postRegister(t, srv, registerBody); w.Code != http.StatusOK {
		t.Fatalf("replay code = %d: %s", w.Code, w.Body.String())
	}
}

func TestBudgetRegisterClampsToDeploymentCeiling(t *testing.T) {
	// The gateway is the single clamp authority: the applied caps are
	// the min of the proposal and the ceiling, per dimension, and the
	// registry records the applied values (never the proposal).
	runs := budget.NewRunBudgets()
	srv := registerHarness(fakeStudioAuth{principal: "sa"}, runs, 500, 1000)
	w := postRegister(t, srv, registerBody)
	if w.Code != http.StatusOK {
		t.Fatalf("code = %d: %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["tokenCap"] != float64(500) || resp["costCapMicros"] != float64(1000) {
		t.Fatalf("applied caps not clamped: %v", resp)
	}
	scopes, _ := runs.Scopes("8f3ac2")
	if len(scopes) != 1 || scopes[0].Cap != 500 {
		t.Fatalf("registry recorded the proposal, not the clamp: %+v", scopes)
	}

	// An unconfigured ceiling defers to the proposal on that dimension.
	runs2 := budget.NewRunBudgets()
	srv2 := registerHarness(fakeStudioAuth{principal: "sa"}, runs2, 0, 1000)
	if w := postRegister(t, srv2, registerBody); w.Code != http.StatusOK {
		t.Fatalf("deferred ceiling code = %d: %s", w.Code, w.Body.String())
	}
	if cost, _ := runs2.CostCapMicros("8f3ac2"); cost != 1000 {
		t.Fatalf("cost not clamped: %d", cost)
	}
	if scopes, _ := runs2.Scopes("8f3ac2"); len(scopes) != 1 || scopes[0].Cap != 1000 {
		t.Fatalf("token cap not deferred: %+v", scopes)
	}
}

func TestBudgetRegisterRefusals(t *testing.T) {
	runs := budget.NewRunBudgets()
	srv := registerHarness(fakeStudioAuth{principal: "sa"}, runs, 0, 0)

	// The credential gate maps the problem verbatim.
	authDenied := registerHarness(fakeStudioAuth{principal: "sa", err: &exchange.Error{
		Status: http.StatusForbidden, Slug: "studio-class-required", Title: "Studio class required", Detail: "no",
	}}, runs, 0, 0)
	if w := postRegister(t, authDenied, registerBody); w.Code != http.StatusForbidden ||
		!strings.Contains(w.Body.String(), ProblemTypePrefix+"studio-class-required") {
		t.Fatalf("non-studio credential: %d %s", w.Code, w.Body.String())
	}

	// A closed run refuses with 409 — after teardown nothing reopens
	// a run's spend.
	if err := runs.RegisterRun("8f3ac2", 10, 0); err != nil {
		t.Fatal(err)
	}
	runs.Close("8f3ac2")
	if w := postRegister(t, srv, registerBody); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), ProblemTypePrefix+"budget-closed") {
		t.Fatalf("closed run: %d %s", w.Code, w.Body.String())
	}

	for _, tc := range []struct {
		label string
		body  string
		want  string
	}{
		{"missing credential", `{"runId":"8f3ac2","tokenCap":10}`, "bad-request"},
		{"negative token cap", `{"credential":"tok","runId":"8f3ac2","tokenCap":-1,"costCapMicros":0}`, "bad-request"},
		{"negative cost cap", `{"credential":"tok","runId":"8f3ac2","tokenCap":1,"costCapMicros":-1}`, "bad-request"},
		{"free-form runId", `{"credential":"tok","runId":"Bad_Run","tokenCap":10}`, "bad-request"},
		{"budget absent", `{"credential":"tok","runId":"8f3ac2","tokenCap":0,"costCapMicros":0}`, "budget-absent"},
	} {
		if w := postRegister(t, srv, tc.body); w.Code != http.StatusBadRequest ||
			!strings.Contains(w.Body.String(), ProblemTypePrefix+tc.want) {
			t.Errorf("%s: %d %s", tc.label, w.Code, w.Body.String())
		}
	}
}

func TestBudgetRegisterUnwiredPosture(t *testing.T) {
	// No studio auth (no lease keys) keeps the not-implemented stub.
	srv := registerHarness(nil, budget.NewRunBudgets(), 0, 0)
	if w := postRegister(t, srv, registerBody); w.Code != http.StatusNotImplemented {
		t.Fatalf("no auth: %d %s", w.Code, w.Body.String())
	}
	// No registry wired refuses honestly, never fakes success.
	srv = registerHarness(fakeStudioAuth{principal: "sa"}, nil, 0, 0)
	if w := postRegister(t, srv, registerBody); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("no registry: %d %s", w.Code, w.Body.String())
	}
}
