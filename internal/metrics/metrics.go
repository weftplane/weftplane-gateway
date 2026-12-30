// Package metrics serves the gateway's Prometheus surface on the ops
// listener (/metrics). Each export binds to a live counter/gauge getter
// — no global registries, no scrape-time mutation of component state.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Sources carries the exportable counters. A nil function omits its
// metric — components that are not wired (Lens sink absent, no durable
// outbox) must not export a misleading zero.
type Sources struct {
	// Backlog is the durable outbox's unflushed row count (nil without
	// Postgres — the in-memory queue drains per flush and is not
	// scrape-durable).
	Backlog func() int64
	// FlushErrs counts flush-tick delivery failures (rows stay queued).
	FlushErrs func() int64
	// EmitErrs counts Emit-path persist failures (never fatal to the caller).
	EmitErrs func() int64
	// Scrubbed counts redaction-hook hits (§8.7 observability).
	Scrubbed func() int64
	// Rejected counts terminal per-record Lens rejects (nil without the
	// Lens sink).
	Rejected func() int64

	// BudgetReservations counts reservations accepted by the budget engine
	// (includes degraded reservations).
	BudgetReservations func() int64
	// BudgetDegraded counts accepted reservations whose synchronous durable
	// persist failed (Reservation.Degraded).
	BudgetDegraded func() int64
	// BudgetDeniedExceeded counts Reserve denials for a scope cap.
	BudgetDeniedExceeded func() int64
	// BudgetDeniedUnavailable counts Reserve denials that failed closed on
	// unavailable durable budget state.
	BudgetDeniedUnavailable func() int64
	// BudgetDeniedRateLimited counts §5.4 concurrency-cap rejections.
	BudgetDeniedRateLimited func() int64
	// BudgetPersistReserveErrs counts failed durable reservation persists
	// (each failed scope write).
	BudgetPersistReserveErrs func() int64
	// BudgetPersistReconcileErrs counts failed durable reconcile persists.
	BudgetPersistReconcileErrs func() int64
	// BudgetPersistReleaseErrs counts failed durable release persists.
	BudgetPersistReleaseErrs func() int64
}

type labeledSeries struct {
	label string
	fn    func() int64
}

// Handler builds the scrape handler over a fresh registry.
func Handler(s Sources) http.Handler {
	reg := prometheus.NewRegistry()
	export := func(name, help string, f func() int64) {
		if f == nil {
			return
		}
		reg.MustRegister(prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: name, Help: help,
		}, func() float64 { return float64(f()) }))
	}
	exportLabeled := func(name, help, labelName string, series []labeledSeries) {
		active := make([]labeledSeries, 0, len(series))
		for _, item := range series {
			if item.fn != nil {
				active = append(active, item)
			}
		}
		if len(active) == 0 {
			return
		}
		desc := prometheus.NewDesc(name, help, []string{labelName}, nil)
		reg.MustRegister(prometheus.CollectorFunc(func(ch chan<- prometheus.Metric) {
			for _, item := range active {
				ch <- prometheus.MustNewConstMetric(desc, prometheus.CounterValue, float64(item.fn()), item.label)
			}
		}))
	}
	export("weftplane_gateway_flush_errors_total",
		"Flush-tick delivery failures; affected rows stay queued in the outbox.", s.FlushErrs)
	export("weftplane_gateway_emit_errors_total",
		"Emit-path persist failures (never fatal to the request caller).", s.EmitErrs)
	export("weftplane_gateway_scrubbed_total",
		"Redaction-hook hits while shaping usage records.", s.Scrubbed)
	export("weftplane_gateway_ingest_rejects_total",
		"Terminal per-record Lens ingest rejections (accepted batches).", s.Rejected)
	export("weftplane_gateway_budget_reservations_total",
		"Budget reservations accepted by the engine (includes degraded reservations, counted separately).",
		s.BudgetReservations)
	export("weftplane_gateway_budget_degraded_total",
		"Accepted budget reservations whose synchronous durable persist failed (in-memory only; Reservation.Degraded).",
		s.BudgetDegraded)
	exportLabeled("weftplane_gateway_budget_denied_total",
		"Budget reservation denials by reason: exceeded (scope cap), unavailable (durable state unavailable), rate_limited (concurrency cap).",
		"reason", []labeledSeries{
			{"exceeded", s.BudgetDeniedExceeded},
			{"unavailable", s.BudgetDeniedUnavailable},
			{"rate_limited", s.BudgetDeniedRateLimited},
		})
	exportLabeled("weftplane_gateway_budget_persist_errors_total",
		"Durable budget persist failures by operation; in-memory state still applies.",
		"operation", []labeledSeries{
			{"reserve", s.BudgetPersistReserveErrs},
			{"reconcile", s.BudgetPersistReconcileErrs},
			{"release", s.BudgetPersistReleaseErrs},
		})
	if s.Backlog != nil {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "weftplane_gateway_outbox_backlog",
			Help: "Unflushed rows in the durable usage outbox.",
		}, func() float64 { return float64(s.Backlog()) }))
	}
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}
