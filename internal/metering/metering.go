// Package metering builds and emits the §5.5 attribution records — the
// C8 producer contract Lens ingests (C8→C9; the attribute set is
// PROPOSED v1, see api/schemas/usage-v1.json).
//
// The redaction hook (§7.4) is the single emission chokepoint:
// every record passes through it inside [Emitter.Emit] regardless of
// constructor, credential-shaped material is scrubbed, and bodies never
// enter records (the Gateway enforces at emission; Lens owns
// storage-side redaction/retention). Delivery is write-behind: Emit
// persists through a [RecordStore] — nil = in-memory queue,
// set = the Postgres usage_outbox durable boundary —
// and batches (default 100 / 2 s) into a Sink for the Lens ingest API.
package metering

import (
	"context"
	"log/slog"
	"regexp"
	"sync"
	"sync/atomic"
	"time"
)

// UsageSchemaVersion is the additive-within-major payload version (§5.5).
const UsageSchemaVersion = 1

// Class is the record's traffic class.
type Class string

// Traffic classes (§5.5).
const (
	ClassModel Class = "model"
	ClassMCP   Class = "mcp"
	ClassA2A   Class = "a2a"
)

// ReleaseRef identifies the release a record attributes to (A2A
// hops attribute to the originating release).
type ReleaseRef struct {
	Cluster   string `json:"cluster"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Digest    string `json:"digest"`
}

// Attempt is one per-attempt line — every billed attempt appears
// (meter == bill: retries are not free).
type Attempt struct {
	Provider          string `json:"provider"`
	Model             string `json:"model"`
	Status            string `json:"status"` // ok | failed | rejected | untranslatable | skipped_breaker_open (grep-verified emitted set)
	TokensIn          int64  `json:"tokens_in"`
	TokensOut         int64  `json:"tokens_out"`
	ProviderRequestID string `json:"provider_request_id,omitempty"`
	LatencyMS         *int64 `json:"latency_ms,omitempty"`
}

// Cost is the priced cost basis (§5.5; price_table_version pins the
// tables so Lens can recompute when tables are corrected).
type Cost struct {
	Currency          string `json:"currency"`
	AmountMicros      int64  `json:"amount_micros"`
	PriceTableVersion int    `json:"price_table_version"`
}

// Enforcement records the enforcement context (§5.5): direct-mode
// releases label the attribution gap (§5.3).
type Enforcement struct {
	Mode         string   `json:"mode"` // gateway | direct
	BudgetScopes []string `json:"budget_scopes"`
	Failover     bool     `json:"failover,omitempty"`
	RateLimited  bool     `json:"rate_limited,omitempty"`
}

// Record is one usage.v1 attribution record — the exact §5.5 shape;
// api/schemas/usage-v1.json is its JSON Schema.
type Record struct {
	UsageSchemaVersion int         `json:"usage_schema_version"`
	Time               time.Time   `json:"time"`
	RequestID          string      `json:"request_id"`
	TraceID            string      `json:"trace_id,omitempty"`
	Class              Class       `json:"class"`
	WorkspaceID        string      `json:"workspace_id"`
	ProjectID          string      `json:"project_id,omitempty"`
	Release            ReleaseRef  `json:"release"`
	LeaseID            string      `json:"lease_id,omitempty"`
	Provider           string      `json:"provider"`
	Model              string      `json:"model"`
	Region             string      `json:"region,omitempty"`
	TokensIn           int64       `json:"tokens_in"`
	TokensOut          int64       `json:"tokens_out"`
	CacheReadTokens    int64       `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens   int64       `json:"cache_write_tokens,omitempty"`
	UsageSource        string      `json:"usage_source"` // provider-reported | estimated
	Attempts           []Attempt   `json:"attempts,omitempty"`
	Cost               *Cost       `json:"cost,omitempty"`
	Enforcement        Enforcement `json:"enforcement"`
}

// Sink delivers a batch to the consumer (Lens ingest API, C9). Failures
// retry with backoff and surface on the backlog metric — the outbox
// guarantees zero-loss regardless of consumer readiness (plan risk 2).
type Sink interface {
	Send(ctx context.Context, batch []Record) error
}

// OutboxRow is one leased record plus its durable identity — the
// (id, emitted_at) pair that keys the partitioned usage_outbox row.
type OutboxRow struct {
	ID        string
	EmittedAt time.Time
	Record    Record
}

// RecordStore is the durable outbox seam: Emit persists through
// Put, the flush loop drains FetchBatch and marks delivered rows. The
// nil-Store default is the in-memory queue, whose rows a replica crash
// loses; a durable store is the zero-loss boundary. Marking
// on a 2xx covers terminal per-record rejects too — the ack contract
// makes those done-never-retried, and Lens's canonical-hash dedup makes
// any crash-between-ack-and-mark re-send a no-op.
type RecordStore interface {
	Put(ctx context.Context, rec Record) error
	FetchBatch(ctx context.Context, n int) ([]OutboxRow, error)
	MarkFlushed(ctx context.Context, id string, emittedAt time.Time) error
	Backlog(ctx context.Context) (int64, error)
}

// SinkFunc adapts a function.
type SinkFunc func(ctx context.Context, batch []Record) error

// Send implements Sink.
func (f SinkFunc) Send(ctx context.Context, batch []Record) error { return f(ctx, batch) }

// Emitter is the write-behind outbox: Emit persists post-redaction (to
// the durable store when configured, else the in-memory queue); the
// flush loop drains batches to the sink. Safe for concurrent use.
type Emitter struct {
	sink          Sink
	store         RecordStore
	log           *slog.Logger
	batchSize     int
	flushInterval time.Duration
	clock         func() time.Time

	mu        sync.Mutex
	queue     []OutboxRow
	backlog   atomic.Int64
	scrubbed  atomic.Int64 // redaction-hook hits (observability for §8.7)
	emitErrs  atomic.Int64 // Emit-path persist failures (never fatal to the caller)
	flushErrs atomic.Int64 // Flush-path delivery failures (rows stay queued)
}

// Options tune the emitter; zero values take the §5.5 defaults
// (100 records / 2 s). Store nil = in-memory; set = durable
// outbox.
type Options struct {
	BatchSize     int
	FlushInterval time.Duration
	Store         RecordStore
	// Log receives the silent-loss floor warn (emit persist failures,
	// one line per tick while the count grows). Nil disables logging.
	Log *slog.Logger
}

// New builds an emitter over the sink.
func New(sink Sink, o Options) *Emitter {
	if o.BatchSize <= 0 {
		o.BatchSize = 100
	}
	if o.FlushInterval <= 0 {
		o.FlushInterval = 2 * time.Second
	}
	return &Emitter{sink: sink, store: o.Store, log: o.Log, batchSize: o.BatchSize, flushInterval: o.FlushInterval, clock: time.Now}
}

// SetClock overrides the clock (tests).
func (e *Emitter) SetClock(now func() time.Time) { e.clock = now }

// Backlog returns the unflushed record count (gateway_usage_flush_backlog,
// §9 metrics: "usage flush backlog"). Durable postures resync it from the
// store every flush tick.
func (e *Emitter) Backlog() int64 { return e.backlog.Load() }

// Scrubbed returns the number of redaction-hook hits observed.
func (e *Emitter) Scrubbed() int64 { return e.scrubbed.Load() }

// EmitErrs returns the number of Emit-path persist failures (durable
// postures only — metering must never break the request path, so the
// loss is surfaced, not fatal).
func (e *Emitter) EmitErrs() int64 { return e.emitErrs.Load() }

// FlushErrs returns the number of flush-tick delivery failures. Rows
// stay queued (zero-loss); the count is the delivery-degradation
// signal.
func (e *Emitter) FlushErrs() int64 { return e.flushErrs.Load() }

// Emit redacts and persists one record. This is the emission chokepoint:
// no module may deliver records without it, and every record
// is scrubbed here even if its constructor was careless — the §8.7
// emitter-bypass guard asserts exactly that.
func (e *Emitter) Emit(rec *Record) {
	if rec == nil {
		return
	}
	rec.UsageSchemaVersion = UsageSchemaVersion
	if rec.Time.IsZero() {
		rec.Time = e.clock().UTC()
	}
	if scrubRecord(rec) {
		e.scrubbed.Add(1)
	}
	if e.store == nil {
		e.mu.Lock()
		e.queue = append(e.queue, OutboxRow{EmittedAt: rec.Time, Record: *rec})
		e.mu.Unlock()
		e.backlog.Add(1)
		return
	}
	if err := e.store.Put(context.Background(), *rec); err != nil {
		e.emitErrs.Add(1)
		return
	}
	e.backlog.Add(1)
}

// Flush delivers up to batchSize records to the sink. Called by Start's
// loop; exported for synchronous draining in tests.
func (e *Emitter) Flush(ctx context.Context) error {
	if e.store != nil {
		return e.flushDurable(ctx)
	}
	e.mu.Lock()
	if len(e.queue) == 0 {
		e.mu.Unlock()
		return nil
	}
	n := e.batchSize
	if n > len(e.queue) {
		n = len(e.queue)
	}
	rows := make([]OutboxRow, n)
	copy(rows, e.queue[:n])
	batch := make([]Record, n)
	for i, r := range rows {
		batch[i] = r.Record
	}
	rest := append([]OutboxRow(nil), e.queue[n:]...)
	e.queue = rest
	e.mu.Unlock()

	if err := e.sink.Send(ctx, batch); err != nil {
		// Put the batch back at the head (zero-loss, retry with backoff).
		e.mu.Lock()
		e.queue = append(rows, e.queue...)
		e.mu.Unlock()
		return err
	}
	e.backlog.Add(-int64(n))
	return nil
}

// flushDurable drains one batch of unflushed rows. On sink failure the
// rows simply stay unflushed — the table is the queue, oldest-first
// refetch preserves order, and Lens's canonical-hash dedup absorbs any
// replica double-send in the pre-mark window.
func (e *Emitter) flushDurable(ctx context.Context) error {
	rows, err := e.store.FetchBatch(ctx, e.batchSize)
	if err != nil {
		return err
	}
	if len(rows) == 0 {
		return nil
	}
	batch := make([]Record, len(rows))
	for i, r := range rows {
		batch[i] = r.Record
	}
	if err := e.sink.Send(ctx, batch); err != nil {
		return err
	}
	for _, r := range rows {
		if err := e.store.MarkFlushed(ctx, r.ID, r.EmittedAt); err != nil {
			return err
		}
	}
	return nil
}

// Start runs the flush loop until ctx is done. Flush failures retry on
// the next tick; in the durable posture the backlog resyncs from the
// store each tick (multi-replica truth beats a drifted local counter).
// The emitErrs warn is the silent-loss floor: one
// line per tick while the persist-failure count grows, never per record.
// Flush failures warn the same way — a sink that silently never accepts
// (misconfigured endpoint, auth) is otherwise invisible.
func (e *Emitter) Start(ctx context.Context) {
	t := time.NewTicker(e.flushInterval)
	defer t.Stop()
	var lastEmitErrs int64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := e.Flush(ctx); err != nil {
				e.flushErrs.Add(1)
				if e.log != nil {
					e.log.Warn("usage flush failed (records queued, delivery retrying)", "err", err.Error())
				}
			}
			if n := e.emitErrs.Load(); n > lastEmitErrs {
				lastEmitErrs = n
				if e.log != nil {
					e.log.Warn("usage record persist failures (records lost, durable boundary degraded)",
						"count", n)
				}
			}
			if e.store != nil {
				if n, err := e.store.Backlog(ctx); err == nil {
					e.backlog.Store(n)
				}
			}
		}
	}
}

// credentialPatterns strips credential-shaped material (§7.4 "never
// recorded, unconditionally"): Authorization bearer material, key-shaped
// strings for the known provider formats, and header-name/value pairs.
var credentialPatterns = regexp.MustCompile(
	`(?i)(bearer\s+[a-z0-9._\-]{8,})` + // Authorization: Bearer …
		`|(x-api-key\s*[:=]\s*\S+)` +
		`|(api-key\s*[:=]\s*\S+)` +
		`|(sk-ant-[a-z0-9\-]{8,})` +
		`|(sk-proj-[a-zA-Z0-9_\-]{8,})` +
		`|(sk-svcacct-[a-zA-Z0-9_\-]{8,})` +
		`|(sk-[a-zA-Z0-9]{16,})` +
		`|(authorization\s*[:=]\s*\S+)`,
)

const scrubbedSentinel = "[REDACTED]"

// scrubString removes credential-shaped substrings; it reports whether
// anything was scrubbed (§8.7 observability).
func scrubString(s string) (string, bool) {
	out := credentialPatterns.ReplaceAllString(s, scrubbedSentinel)
	return out, out != s
}

// scrubRecord walks the record's free-text fields — the invariant is
// that every field is scrubbed even if its constructor was careless
// (§7.4/§8.7): RequestID/TraceID are client-supplied; Model (a2a: the
// peer release id, a client header), Region, Cost.Currency,
// Enforcement.BudgetScopes and the Attempt strings can carry
// caller-controlled text. Provider is deliberately excluded — it is a
// boundary-validated enum (class-conditional mapping; unknown providers
// reject 502 before transiting), and validated enums cannot carry
// credential-shaped text by construction. Bodies are structurally
// absent (no such field).
func scrubRecord(r *Record) bool {
	hit := false
	scrub := func(s string) string {
		out, ok := scrubString(s)
		if ok {
			hit = true
		}
		return out
	}
	r.RequestID = scrub(r.RequestID)
	r.TraceID = scrub(r.TraceID)
	r.Model = scrub(r.Model)
	r.Region = scrub(r.Region)
	if r.Cost != nil {
		r.Cost.Currency = scrub(r.Cost.Currency)
	}
	for i := range r.Enforcement.BudgetScopes {
		r.Enforcement.BudgetScopes[i] = scrub(r.Enforcement.BudgetScopes[i])
	}
	for i := range r.Attempts {
		r.Attempts[i].Provider = scrub(r.Attempts[i].Provider)
		r.Attempts[i].Model = scrub(r.Attempts[i].Model)
		r.Attempts[i].Status = scrub(r.Attempts[i].Status)
		r.Attempts[i].ProviderRequestID = scrub(r.Attempts[i].ProviderRequestID)
	}
	return hit
}
