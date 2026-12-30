package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func scrape(t *testing.T, s Sources) string {
	t.Helper()
	w := httptest.NewRecorder()
	Handler(s).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", w.Code)
	}
	return w.Body.String()
}

func TestHandlerRendersBudgetMetrics(t *testing.T) {
	body := scrape(t, Sources{
		BudgetReservations:         func() int64 { return 4 },
		BudgetDegraded:             func() int64 { return 2 },
		BudgetDeniedExceeded:       func() int64 { return 3 },
		BudgetDeniedUnavailable:    func() int64 { return 5 },
		BudgetDeniedRateLimited:    func() int64 { return 7 },
		BudgetPersistReserveErrs:   func() int64 { return 11 },
		BudgetPersistReconcileErrs: func() int64 { return 13 },
		BudgetPersistReleaseErrs:   func() int64 { return 17 },
	})
	want := []string{
		"# HELP weftplane_gateway_budget_reservations_total Budget reservations accepted by the engine (includes degraded reservations, counted separately).",
		"# TYPE weftplane_gateway_budget_reservations_total counter",
		"weftplane_gateway_budget_reservations_total 4",
		"# HELP weftplane_gateway_budget_degraded_total Accepted budget reservations whose synchronous durable persist failed (in-memory only; Reservation.Degraded).",
		"# TYPE weftplane_gateway_budget_degraded_total counter",
		"weftplane_gateway_budget_degraded_total 2",
		"# HELP weftplane_gateway_budget_denied_total Budget reservation denials by reason: exceeded (scope cap), unavailable (durable state unavailable), rate_limited (concurrency cap).",
		"# TYPE weftplane_gateway_budget_denied_total counter",
		`weftplane_gateway_budget_denied_total{reason="exceeded"} 3`,
		`weftplane_gateway_budget_denied_total{reason="unavailable"} 5`,
		`weftplane_gateway_budget_denied_total{reason="rate_limited"} 7`,
		"# TYPE weftplane_gateway_budget_persist_errors_total counter",
		`weftplane_gateway_budget_persist_errors_total{operation="reserve"} 11`,
		`weftplane_gateway_budget_persist_errors_total{operation="reconcile"} 13`,
		`weftplane_gateway_budget_persist_errors_total{operation="release"} 17`,
	}
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("metrics body missing %q\n%s", w, body)
		}
	}
}

func TestHandlerOmitsUnwiredBudgetMetrics(t *testing.T) {
	body := scrape(t, Sources{})
	if strings.Contains(body, "weftplane_gateway_budget_") {
		t.Errorf("nil budget sources must omit metrics:\n%s", body)
	}

	body = scrape(t, Sources{BudgetDeniedExceeded: func() int64 { return 1 }})
	if !strings.Contains(body, `weftplane_gateway_budget_denied_total{reason="exceeded"} 1`) {
		t.Errorf("exceeded series missing:\n%s", body)
	}
	if strings.Contains(body, `reason="unavailable"`) || strings.Contains(body, `reason="rate_limited"`) {
		t.Errorf("nil reason callbacks must be omitted:\n%s", body)
	}
	if strings.Contains(body, "weftplane_gateway_budget_reservations_total") {
		t.Errorf("nil reservation callback must be omitted:\n%s", body)
	}
}

func TestHandlerReadsLiveBudgetValues(t *testing.T) {
	var n atomic.Int64
	h := Handler(Sources{BudgetReservations: n.Load})
	scrape := func() string {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		return w.Body.String()
	}
	n.Store(1)
	if body := scrape(); !strings.Contains(body, "weftplane_gateway_budget_reservations_total 1") {
		t.Errorf("first scrape missing value:\n%s", body)
	}
	n.Store(2)
	if body := scrape(); !strings.Contains(body, "weftplane_gateway_budget_reservations_total 2") {
		t.Errorf("second scrape not live:\n%s", body)
	}
}
