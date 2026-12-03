package leaseadmin

// Teardown admin surface tests (§5.5, OQ-studio-04): peer-allowlisted
// revoke + budget close, idempotent shapes, deny-by-default without a
// verified peer.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-gateway/internal/budget"
)

type fakeRevoker struct {
	byID     map[string]int64
	byIDErr  error
	byAud    map[string]int64
	byAudErr error
	lastAud  string
}

func (f *fakeRevoker) RevokeByID(_ context.Context, leaseID string) (int64, error) {
	if f.byIDErr != nil {
		return 0, f.byIDErr
	}
	return f.byID[leaseID], nil
}

func (f *fakeRevoker) RevokeByAudience(_ context.Context, audience string) (int64, error) {
	if f.byAudErr != nil {
		return 0, f.byAudErr
	}
	f.lastAud = audience
	return f.byAud[audience], nil
}

func corePeer(r *http.Request) {
	uri, _ := url.Parse("spiffe://td/ns/core/sa/core")
	r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{URIs: []*url.URL{uri}}}}}
}

func admin(t *testing.T, revoker LeaseRevoker, runs *budget.RunBudgets) *Admin {
	t.Helper()
	a, err := New(Config{Revoker: revoker, Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestRevokeDeniesWithoutVerifiedPeer(t *testing.T) {
	// No mTLS peer: denied regardless of body — the 9443 listener is
	// mTLS-only, and the admin surface trusts only the allowlist.
	a := admin(t, &fakeRevoker{}, nil)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/leases/revoke", strings.NewReader(`{"audience":"wp:sbx:8f3ac2"}`))
	a.HandleRevoke()(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatalf("revoke without peer = %d, want 403", w.Code)
	}
}

func TestRevokeByAudience(t *testing.T) {
	rev := &fakeRevoker{byAud: map[string]int64{"wp:sbx:8f3ac2": 2}}
	a := admin(t, rev, nil)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/leases/revoke", strings.NewReader(`{"audience":"wp:sbx:8f3ac2"}`))
	corePeer(req)
	a.HandleRevoke()(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("revoke = %d body %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"revoked":2`) {
		t.Fatalf("body = %s", w.Body.String())
	}
	if rev.lastAud != "wp:sbx:8f3ac2" {
		t.Fatalf("audience = %q", rev.lastAud)
	}
}

func TestRevokeRequiresTarget(t *testing.T) {
	a := admin(t, &fakeRevoker{}, nil)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/leases/revoke", strings.NewReader(`{}`))
	corePeer(req)
	a.HandleRevoke()(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("targetless revoke = %d, want 400", w.Code)
	}
}

func TestRevokeByID(t *testing.T) {
	rev := &fakeRevoker{byID: map[string]int64{"01940000-0000-7000-8000-000000000001": 1}}
	a := admin(t, rev, nil)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/leases/revoke", strings.NewReader(`{"leaseId":"01940000-0000-7000-8000-000000000001"}`))
	corePeer(req)
	a.HandleRevoke()(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"revoked":1`) {
		t.Fatalf("revoke by id = %d body %s", w.Code, w.Body.String())
	}
}

func TestBudgetCloseIdempotent(t *testing.T) {
	runs := budget.NewRunBudgets()
	if err := runs.Register("8f3ac2", []budget.ScopeCap{{Scope: "run/8f3ac2", Window: budget.WindowRun, Cap: 100}}); err != nil {
		t.Fatal(err)
	}
	a := admin(t, &fakeRevoker{}, runs)
	post := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/v1/budgets/close", strings.NewReader(`{"runId":"8f3ac2"}`))
		corePeer(req)
		a.HandleBudgetClose()(w, req)
		return w
	}
	if w := post(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"closed":true`) {
		t.Fatalf("close = %d body %s", w.Code, w.Body.String())
	}
	if !runs.Closed("8f3ac2") {
		t.Fatal("run budget not closed")
	}
	if w := post(); w.Code != http.StatusOK {
		t.Fatalf("second close = %d (close must be idempotent)", w.Code)
	}
}

func TestBudgetCloseUnknownRunStillSucceeds(t *testing.T) {
	// A finalizer may fire for a run whose budget never registered;
	// close is closing, reported honestly.
	runs := budget.NewRunBudgets()
	a := admin(t, &fakeRevoker{}, runs)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/budgets/close", strings.NewReader(`{"runId":"ghost"}`))
	corePeer(req)
	a.HandleBudgetClose()(w, req)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"known":false`) {
		t.Fatalf("unknown close = %d body %s", w.Code, w.Body.String())
	}
}

func TestBudgetCloseWithoutRegistryUnavailable(t *testing.T) {
	// No registry wired: 503, never a fabricated success.
	a := admin(t, &fakeRevoker{}, nil)
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/budgets/close", strings.NewReader(`{"runId":"8f3ac2"}`))
	corePeer(req)
	a.HandleBudgetClose()(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("close without registry = %d, want 503", w.Code)
	}
}
