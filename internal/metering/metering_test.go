package metering

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a race-safe buffer for log-capture assertions.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// fakeStore is the durable-seam test double: rows persist until marked;
// FetchBatch refetches unmarked rows exactly like the outbox table.
type fakeStore struct {
	mu       sync.Mutex
	rows     []OutboxRow
	flushed  map[string]bool
	nextID   int
	putErr   error
	markErr  error
	putCalls []Record
}

func newFakeStore() *fakeStore { return &fakeStore{flushed: map[string]bool{}} }

func (f *fakeStore) Put(_ context.Context, rec Record) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.putCalls = append(f.putCalls, rec)
	if f.putErr != nil {
		return f.putErr
	}
	f.nextID++
	id := strconv.Itoa(f.nextID)
	f.rows = append(f.rows, OutboxRow{ID: id, EmittedAt: rec.Time, Record: rec})
	return nil
}

func (f *fakeStore) FetchBatch(_ context.Context, n int) ([]OutboxRow, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []OutboxRow
	for _, r := range f.rows {
		if f.flushed[r.ID] {
			continue
		}
		out = append(out, r)
		if len(out) == n {
			break
		}
	}
	return out, nil
}

func (f *fakeStore) MarkFlushed(_ context.Context, id string, _ time.Time) error {
	if f.markErr != nil {
		return f.markErr
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.flushed[id] = true
	return nil
}

func (f *fakeStore) Backlog(_ context.Context) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var n int64
	for _, r := range f.rows {
		if !f.flushed[r.ID] {
			n++
		}
	}
	return n, nil
}

func (f *fakeStore) unflushed() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, r := range f.rows {
		if !f.flushed[r.ID] {
			n++
		}
	}
	return n
}

type memSink struct {
	mu       sync.Mutex
	batches  [][]Record
	failNext bool
	failAll  bool
}

func (m *memSink) Send(_ context.Context, batch []Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failAll {
		return errors.New("sink down")
	}
	if m.failNext {
		m.failNext = false
		return errors.New("sink down")
	}
	m.batches = append(m.batches, batch)
	return nil
}

func (m *memSink) count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, b := range m.batches {
		n += len(b)
	}
	return n
}

func TestEmitStampsAndEnqueues(t *testing.T) {
	sink := &memSink{}
	e := New(sink, Options{})
	now := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	e.SetClock(func() time.Time { return now })
	e.Emit(&Record{Class: ClassModel, RequestID: "r1"})
	e.Emit(nil) // no-op
	if e.Backlog() != 1 {
		t.Errorf("backlog = %d, want 1", e.Backlog())
	}
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if e.Backlog() != 0 {
		t.Errorf("backlog after flush = %d", e.Backlog())
	}
	rec := sink.batches[0][0]
	if rec.UsageSchemaVersion != UsageSchemaVersion || !rec.Time.Equal(now) {
		t.Errorf("chokepoint stamping broken: v=%d t=%v", rec.UsageSchemaVersion, rec.Time)
	}
}

func TestRedactionChokepointScrubsCredentials(t *testing.T) {
	sink := &memSink{}
	e := New(sink, Options{})
	e.Emit(&Record{Class: ClassModel, Attempts: []Attempt{{
		Provider:          "anthropic",
		ProviderRequestID: "req_1 sk-ant-api03-abcdefghijklmnop Bearer abcdefghijklmno",
	}}})
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := sink.batches[0][0].Attempts[0].ProviderRequestID
	if strings.Contains(got, "sk-ant-") || strings.Contains(got, "Bearer abc") {
		t.Errorf("credential survived the chokepoint: %q", got)
	}
	if !strings.Contains(got, "[REDACTED]") {
		t.Errorf("expected redaction sentinel, got %q", got)
	}
	if e.Scrubbed() != 1 {
		t.Errorf("scrubbed counter = %d, want 1", e.Scrubbed())
	}
}

func TestRedactionGoldenCases(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain-request-id", "plain-request-id"},
		// Over-redaction is fail-safe: the authz header match stops at the
		// space and the key-shaped token inside is caught separately.
		{"Authorization: Bearer sk-1234567890abcdef", "[REDACTED] [REDACTED]"},
		{"x-api-key: secretvalue1", "[REDACTED]"},
		{"api-key=secretvalue1", "[REDACTED]"},
		{"sk-ant-api03-tiny", "[REDACTED]"},
		{"hdr sk-abcdefghijklmnop12 tail", "hdr [REDACTED] tail"},
		// Hyphenated OpenAI project/service-account key forms (the generic
		// sk- run stops at the first hyphen).
		{"sk-proj-T3blXs9Rz3nSgHP4CMetdZvukLuh4tFb4CzmJpEU", "[REDACTED]"},
		{"sk-svcacct-abcdEFGH-ijkl_MNOpqrst-UVWXYZ0123", "[REDACTED]"},
		{"embedded sk-proj-4gv0pMaJx8qLmN2vRtY7WzK3hB9dC5fG1 key", "embedded [REDACTED] key"},
		{"sk-proj-short", "sk-proj-short"}, // under the shape threshold: not credential-shaped
	}
	for _, c := range cases {
		got, _ := scrubString(c.in)
		if got != c.want {
			t.Errorf("scrub(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestScrubRecordWidenedSet(t *testing.T) {
	// Credential-shaped text anywhere in the widened free-text set is
	// redacted; benign ids/enums pass through byte-identical. Provider
	// is the deliberate exception (boundary-validated enum).
	rec := &Record{
		RequestID: "req sk-ant-api03-abcdefghijklmnop",
		Model:     "claude-sonnet-5-5 sk-ant-api03-abcdefghijklmnop",
		Region:    "us-east-1 sk-abcdefghijklmnop12",
		Cost:      &Cost{Currency: "USD sk-abcdefghijklmnop12", AmountMicros: 5},
		Enforcement: Enforcement{
			Mode:         "gateway",
			BudgetScopes: []string{"release/c/ns/rel", "api-key=secretvalue1"},
		},
		Provider: "sk-ant-api03-should-survive-boundary-enum-rule",
		Attempts: []Attempt{{
			Provider:          "anthropic",
			Model:             "claude-sonnet-5-5",
			Status:            "ok sk-abcdefghijklmnop12",
			ProviderRequestID: "req_1",
		}},
	}
	if !scrubRecord(rec) {
		t.Fatal("scrubRecord reported no hits")
	}
	for _, c := range []struct{ field, got string }{
		{"request_id", rec.RequestID},
		{"model", rec.Model},
		{"region", rec.Region},
		{"cost.currency", rec.Cost.Currency},
		{"budget_scopes[1]", rec.Enforcement.BudgetScopes[1]},
		{"attempts[0].status", rec.Attempts[0].Status},
	} {
		if strings.Contains(c.got, "sk-") {
			t.Errorf("%s survived the chokepoint: %q", c.field, c.got)
		}
	}
	if rec.Enforcement.BudgetScopes[0] != "release/c/ns/rel" ||
		rec.Attempts[0].Model != "claude-sonnet-5-5" ||
		rec.RequestID != "req [REDACTED]" {
		t.Errorf("benign values mutated: %+v", rec)
	}
	if rec.Provider != "sk-ant-api03-should-survive-boundary-enum-rule" {
		t.Errorf("Provider is a boundary-validated enum and must not be scrubbed: %q", rec.Provider)
	}

	nilCost := &Record{RequestID: "r"}
	scrubRecord(nilCost) // must not panic
}

func TestFlushBatchesBySize(t *testing.T) {
	sink := &memSink{}
	e := New(sink, Options{BatchSize: 2})
	for i := 0; i < 3; i++ {
		e.Emit(&Record{RequestID: "r"})
	}
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := sink.count(); n != 2 {
		t.Errorf("first flush delivered %d, want batch of 2", n)
	}
	if e.Backlog() != 1 {
		t.Errorf("backlog = %d, want 1", e.Backlog())
	}
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := sink.count(); n != 3 {
		t.Errorf("total delivered %d, want 3", n)
	}
}

func TestFlushFailureRequeuesAtHeadZeroLoss(t *testing.T) {
	sink := &memSink{}
	e := New(sink, Options{BatchSize: 10})
	e.Emit(&Record{RequestID: "first"})
	e.Emit(&Record{RequestID: "second"})
	sink.failNext = true
	if err := e.Flush(context.Background()); err == nil {
		t.Fatal("expected sink failure")
	}
	if e.Backlog() != 2 {
		t.Errorf("failed batch must stay in backlog, got %d", e.Backlog())
	}
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := sink.count(); n != 2 {
		t.Fatalf("records lost across failure: %d", n)
	}
	order := sink.batches[0][0].RequestID + "," + sink.batches[0][1].RequestID
	if order != "first,second" {
		t.Errorf("requeued batch lost order: %s", order)
	}
}

func TestDurableEmitPersistsScrubbedRecord(t *testing.T) {
	store := newFakeStore()
	e := New(&memSink{}, Options{Store: store})
	e.Emit(&Record{RequestID: "r1", Model: "m sk-abcdefghijklmnop12", Attempts: []Attempt{{Status: "ok"}}})
	if len(store.putCalls) != 1 {
		t.Fatalf("durable Emit must persist exactly one record, got %d", len(store.putCalls))
	}
	if strings.Contains(store.putCalls[0].Model, "sk-") {
		t.Errorf("record persisted unscrubbed: %q", store.putCalls[0].Model)
	}
	if e.Scrubbed() != 1 {
		t.Errorf("scrubbed counter = %d, want 1", e.Scrubbed())
	}
}

func TestDurableEmitPutFailureCountedNotFatal(t *testing.T) {
	store := newFakeStore()
	store.putErr = errors.New("db down")
	e := New(&memSink{}, Options{Store: store})
	e.Emit(&Record{RequestID: "r1"})
	if e.EmitErrs() != 1 {
		t.Errorf("EmitErrs = %d, want 1", e.EmitErrs())
	}
	if e.Backlog() != 0 {
		t.Errorf("failed put must not count toward backlog, got %d", e.Backlog())
	}
}

func TestDurableFlushDrainsAndMarks(t *testing.T) {
	store := newFakeStore()
	sink := &memSink{}
	e := New(sink, Options{Store: store, BatchSize: 2})
	e.Emit(&Record{RequestID: "a"})
	e.Emit(&Record{RequestID: "b"})
	e.Emit(&Record{RequestID: "c"})
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := sink.count(); n != 2 {
		t.Errorf("batch size respected: sent %d, want 2", n)
	}
	if u := store.unflushed(); u != 1 {
		t.Errorf("flushed rows must be marked, %d unflushed left", u)
	}
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u := store.unflushed(); u != 0 {
		t.Errorf("backlog drain incomplete: %d unflushed", u)
	}
	if !store.flushed["1"] || !store.flushed["2"] || !store.flushed["3"] {
		t.Errorf("marks misrouted: %v", store.flushed)
	}
}

func TestDurableFlushErrorLeavesRowsForRetry(t *testing.T) {
	store := newFakeStore()
	sink := &memSink{failNext: true}
	e := New(sink, Options{Store: store})
	e.Emit(&Record{RequestID: "a"})
	if err := e.Flush(context.Background()); err == nil {
		t.Fatal("expected sink failure")
	}
	if u := store.unflushed(); u != 1 {
		t.Errorf("rows must stay unflushed on sink failure, %d unflushed", u)
	}
	sink.failNext = false
	if err := e.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if u := store.unflushed(); u != 0 {
		t.Errorf("zero-loss retry failed: %d unflushed", u)
	}
}

func TestDurableEmitFailuresWarnOncePerTick(t *testing.T) {
	store := newFakeStore()
	store.putErr = errors.New("db down")
	var buf syncBuffer
	e := New(&memSink{}, Options{
		Store:         store,
		FlushInterval: 10 * time.Millisecond,
		Log:           slog.New(slog.NewTextHandler(&buf, nil)),
	})
	e.Emit(&Record{RequestID: "a"})
	e.Emit(&Record{RequestID: "b"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Start(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(buf.String(), "persist failures") && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(buf.String(), "persist failures") {
		t.Fatal("emit-err silent-loss floor never warned")
	}
	// Two failing records in one tick window: exactly one warn line
	// (per-tick floor, never per-record spam).
	if n := strings.Count(buf.String(), "persist failures"); n != 1 {
		t.Errorf("warn lines = %d, want 1", n)
	}
}

func TestDurableBacklogResyncsFromStore(t *testing.T) {
	store := newFakeStore()
	e := New(&memSink{}, Options{Store: store, FlushInterval: 10 * time.Millisecond})
	e.Emit(&Record{RequestID: "a"})
	// Simulate another replica flushing the row out from under us: the
	// next Start tick must adopt the store's truth over the local
	// counter.
	store.mu.Lock()
	store.flushed["1"] = true
	store.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Start(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for e.Backlog() != 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	<-done
	if e.Backlog() != 0 {
		t.Errorf("backlog did not resync from store: %d", e.Backlog())
	}
}

func TestFlushFailuresWarnWithRowsStayQueued(t *testing.T) {
	store := newFakeStore()
	sink := &memSink{failAll: true}
	var buf syncBuffer
	e := New(sink, Options{
		Store:         store,
		FlushInterval: 10 * time.Millisecond,
		Log:           slog.New(slog.NewTextHandler(&buf, nil)),
	})
	e.Emit(&Record{RequestID: "a"})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Start(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(buf.String(), "usage flush failed") && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	cancel()
	<-done
	if !strings.Contains(buf.String(), "usage flush failed") {
		t.Fatal("flush failure never warned — a dead sink would be invisible")
	}
	if e.FlushErrs() == 0 {
		t.Error("flushErrs counter not incremented")
	}
	// The failure is not loss: the row stays queued for the next tick.
	if u := store.unflushed(); u != 1 {
		t.Errorf("rows must stay queued on flush failure, %d unflushed", u)
	}
}
