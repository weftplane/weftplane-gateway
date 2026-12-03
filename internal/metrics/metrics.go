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
	export("weftplane_gateway_flush_errors_total",
		"Flush-tick delivery failures; affected rows stay queued in the outbox.", s.FlushErrs)
	export("weftplane_gateway_emit_errors_total",
		"Emit-path persist failures (never fatal to the request caller).", s.EmitErrs)
	export("weftplane_gateway_scrubbed_total",
		"Redaction-hook hits while shaping usage records.", s.Scrubbed)
	export("weftplane_gateway_ingest_rejects_total",
		"Terminal per-record Lens ingest rejections (accepted batches).", s.Rejected)
	if s.Backlog != nil {
		reg.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "weftplane_gateway_outbox_backlog",
			Help: "Unflushed rows in the durable usage outbox.",
		}, func() float64 { return float64(s.Backlog()) }))
	}
	return promhttp.HandlerFor(reg, promhttp.HandlerOpts{})
}
