package router

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/vault"
)

// Failover/timeout budget (§5.2 table): max 2 retries per provider, max 3
// providers touched, backoff 1 s ×4 with 10% jitter, 120 s overall
// deadline. Connect (5 s) and time-to-first-byte (30 s) live in the
// ssrf transport and are shared by all attempts.
const (
	MaxRetriesPerProvider = 2
	MaxProvidersTouched   = 3
	BackoffFactor         = 4
	BackoffJitter         = 0.10
	OverallDeadline       = 120 * time.Second
)

// dialLoop runs the failover state machine (§5.2): consult the breaker,
// dial (shape → key → attempt) with retries/backoff, fail over on
// 429/529/5xx/408/transport errors, and never fail over on other 4xx —
// those fail visibly with a sanitized summary (the provider body is never
// proxied raw, §5.2). Streaming dials pump to the sink; once a chunk is
// delivered, failures are final.
func (r *Router) dialLoop(ctx context.Context, req *Request, doc *policy.Document, candidates []Candidate, sink ChunkSink, res *budget.Reservation) (*Result, error) {
	out := &Result{}
	touched := 0
	delivered := false
	var lastErr error

	for i, cand := range candidates {
		if touched >= MaxProvidersTouched {
			break
		}
		bkey := breakerKeyOf(cand)
		if r.breakers.Open(bkey) {
			out.Attempts = append(out.Attempts, AttemptRecord{Attempt: metering.Attempt{
				Provider: cand.Provider, Model: cand.Model, Status: "skipped_breaker_open",
			}})
			continue
		}
		touched++
		if i > 0 {
			out.Failover = true
		}

		for attempt := 0; attempt <= MaxRetriesPerProvider; attempt++ {
			if attempt > 0 && !r.wait(ctx, backoff(attempt)) {
				break
			}
			att := metering.Attempt{Provider: cand.Provider, Model: cand.Model, Status: "failed"}

			// The per-attempt deadline governs non-streaming attempts
			// end-to-end. A streaming attempt gets no wall-clock deadline:
			// a live SSE body would be cut mid-flight at the deadline, and
			// its dial context must live until the stream closes. The
			// header phase of a stream is bounded by the transport's
			// ResponseHeaderTimeout.
			var attemptCtx context.Context
			var cancel context.CancelFunc
			if streamingAttempt(req) {
				attemptCtx, cancel = context.WithCancel(ctx)
			} else {
				attemptCtx, cancel = context.WithTimeout(ctx, OverallDeadline)
			}
			resp, dialErr := r.dialOnce(attemptCtx, req, cand, &att)
			if dialErr == nil && resp.Stream != nil {
				// The dial context lives exactly as long as the stream
				// body (net/http ties the body to the request context):
				// the router releases it on close, whoever closes first.
				resp.Stream = &streamCanceler{Stream: resp.Stream, cancel: cancel}
			} else {
				cancel()
			}

			if dialErr != nil {
				lastErr = dialErr
				switch {
				case errors.Is(dialErr, adapter.ErrUnshappable), errors.Is(dialErr, adapter.ErrUntranslatable):
					// Cross-shape translation refused a feature: candidate
					// ineligible, recorded, never silently dropped (§5.2).
					att.Status = "untranslatable"
				case errors.Is(dialErr, vault.ErrUnavailable):
					// Missing key is workspace state, not provider health —
					// no breaker trip, no retry (a retry cannot fix it).
					att.Status = "failed"
					out.Attempts = append(out.Attempts, AttemptRecord{Attempt: att})
					goto nextCandidate
				default:
					r.breakers.Record(bkey, false)
				}
				out.Attempts = append(out.Attempts, AttemptRecord{Attempt: att})
				continue
			}

			if isFailoverStatus(resp.StatusCode) {
				lastErr = fmt.Errorf("provider %s status %d", cand.Provider, resp.StatusCode)
				r.breakers.Record(bkey, false)
				// An error body can arrive SSE-shaped; never leak it.
				if resp.Stream != nil {
					resp.Stream.Close()
				}
				out.Attempts = append(out.Attempts, AttemptRecord{Attempt: att})
				continue
			}

			if resp.StatusCode >= 400 {
				// Request error: the provider rejected the call — failover
				// never applies (§5.2); the body is not proxied raw.
				att.Status = "rejected"
				if resp.Stream != nil {
					resp.Stream.Close()
				}
				out.Attempts = append(out.Attempts, AttemptRecord{Attempt: att})
				return out, fmt.Errorf("%w: provider %s rejected the request (status %d)", ErrProviderUnavailable, cand.Provider, resp.StatusCode)
			}

			r.breakers.Record(bkey, true)
			att.Status = "ok"

			if resp.Stream != nil {
				if sink == nil {
					resp.Stream.Close()
					return out, ErrBadRequest
				}
				usage, pumpErr := r.pumpStream(req, cand, &att, resp.Stream, sink, &delivered)
				if usage != nil {
					att.TokensIn = usage.TokensIn
					att.TokensOut = usage.TokensOut
					att.ProviderRequestID = usage.ProviderRequestID
				}
				out.Attempts = append(out.Attempts, AttemptRecord{Attempt: att})
				if pumpErr == nil {
					if usage != nil {
						out.Usage = sumUsage(out.Usage, *usage)
					}
					out.Response = resp
					return out, nil
				}
				lastErr = pumpErr
				if delivered {
					// A token reached the client: the failure is visible
					// and failover is over.
					return out, fmt.Errorf("%w: stream failed after first token", ErrProviderUnavailable)
				}
				continue
			}

			u, ok := r.deps.Registry.Get(cand.Provider)
			if ok {
				if usage, parsed := u.ParseUsage(resp.Body); parsed {
					att.TokensIn, att.TokensOut = usage.TokensIn, usage.TokensOut
					att.ProviderRequestID = usage.ProviderRequestID
					out.Usage = sumUsage(out.Usage, usage)
				}
			}
			out.Attempts = append(out.Attempts, AttemptRecord{Attempt: att})
			out.Response = resp
			return out, nil
		}
	nextCandidate:
	}

	if delivered {
		return out, fmt.Errorf("%w: stream failed after first token", ErrProviderUnavailable)
	}
	if errors.Is(lastErr, vault.ErrUnavailable) {
		return out, ErrKeyUnavailable
	}
	if lastErr != nil {
		return out, fmt.Errorf("%w: %v", ErrProviderUnavailable, lastErr)
	}
	return out, ErrNoCandidates
}

// dialOnce shapes, keys, and performs one dial, filling att's latency.
// Shape and parse errors mean the candidate cannot carry this request
// (ineligible); vault errors mean the workspace's key is unavailable.
func (r *Router) dialOnce(ctx context.Context, req *Request, cand Candidate, att *metering.Attempt) (*adapter.Response, error) {
	ad, ok := r.deps.Registry.Get(cand.Provider)
	if !ok {
		return nil, fmt.Errorf("router: no adapter for %q", cand.Provider)
	}

	var shaped *adapter.Request
	var err error
	mref := adapter.ModelRef{Provider: cand.Provider, Model: cand.Model, Region: cand.Region}

	switch {
	case req.Infer != nil:
		shaped, err = ad.Shape(ctx, req.Infer, mref, req.Infer.Stream)
	case req.Passthrough != nil:
		pt := req.Passthrough
		if cand.Provider == pt.Provider {
			shaped, err = ad.ShapePassthrough(ctx, pt.Path, pt.Query, pt.Body, pt.Stream)
		} else {
			// Cross-shape failover: parse the body into the neutral IR and
			// shape it for this candidate's wire (§5.2 translation matrix).
			src, ok := r.deps.Registry.Get(pt.Provider)
			if !ok {
				return nil, fmt.Errorf("router: unknown passthrough provider %q", pt.Provider)
			}
			neutral, perr := src.ParsePassthrough(pt.Body)
			if perr != nil {
				return nil, perr
			}
			shaped, err = ad.Shape(ctx, neutral, mref, pt.Stream)
		}
	default:
		return nil, ErrBadRequest
	}
	if err != nil {
		return nil, err
	}

	key, err := r.deps.Keys.Key(ctx, req.WorkspaceID, cand.Provider)
	if err != nil {
		return nil, err
	}
	if !streamingAttempt(req) {
		shaped.Timeout = OverallDeadline
	}

	start := r.now()
	resp, err := ad.Dial(ctx, shaped, key)
	lat := r.now().Sub(start).Milliseconds()
	att.LatencyMS = &lat
	return resp, err
}

// streamingAttempt reports whether the request's wire shape asked for a
// stream (the response shape is checked separately — a stream response
// always binds its own context via cancelOnClose regardless).
func streamingAttempt(req *Request) bool {
	if req.Infer != nil {
		return req.Infer.Stream
	}
	if req.Passthrough != nil {
		return req.Passthrough.Stream
	}
	return false
}

// pumpStream tees one stream: each parsed payload feeds usage extraction
// and the sink. delivered flips true on the first successful WriteChunk
// (the router's delivered latch). The stream is always closed.
func (r *Router) pumpStream(req *Request, cand Candidate, att *metering.Attempt, stream adapter.Stream, sink ChunkSink, delivered *bool) (u *adapter.Usage, err error) {
	ad, ok := r.deps.Registry.Get(cand.Provider)
	if !ok {
		stream.Close()
		return nil, fmt.Errorf("router: no adapter for %q", cand.Provider)
	}
	defer func() {
		cerr := stream.Close()
		if err == nil && cerr != nil {
			err = cerr
		}
	}()

	var acc adapter.Usage
	sawUsage := false
	for {
		data, nerr := stream.Next()
		if nerr == io.EOF {
			if sawUsage {
				acc.Source = adapter.UsageProviderReported
				return &acc, nil
			}
			return nil, nil
		}
		if nerr != nil {
			return &acc, nerr
		}
		if parsed, perr := ad.ParseStreamUsage(data); perr {
			adapter.MergeStreamUsage(&acc, parsed)
			sawUsage = true
		}
		if werr := sink.WriteChunk(data); werr != nil {
			// Client went away: the route is over regardless of the
			// provider's state — deliverable count latches, no failover.
			*delivered = true
			return &acc, werr
		}
		*delivered = true
	}
}

// streamCanceler binds an attempt's dial context to the stream body: the
// router guarantees the context is released on close regardless of the
// adapter's own lifecycle.
type streamCanceler struct {
	adapter.Stream
	cancel context.CancelFunc
}

func (s *streamCanceler) Close() error {
	err := s.Stream.Close()
	s.cancel()
	return err
}

// sumUsage adds one attempt's billed usage to the running total
// (meter == bill — every billed attempt is charged).
func sumUsage(dst, src adapter.Usage) adapter.Usage {
	dst.TokensIn += src.TokensIn
	dst.TokensOut += src.TokensOut
	dst.CacheReadTokens += src.CacheReadTokens
	dst.CacheWriteTokens += src.CacheWriteTokens
	if src.ProviderRequestID != "" {
		dst.ProviderRequestID = src.ProviderRequestID
	}
	if src.Source == adapter.UsageProviderReported {
		dst.Source = adapter.UsageProviderReported
	} else if dst.Source == "" {
		dst.Source = src.Source
	}
	return dst
}

// settle closes out the reservation and emits the §5.5 record — the
// reconcile when any usage was billed, the release when none was (failed
// calls the provider did not bill are not charged).
func (r *Router) settle(ctx context.Context, req *Request, doc *policy.Document, out *Result, res *budget.Reservation) {
	if out == nil || res == nil {
		return
	}
	var in, outT int64
	if out.Usage.Source == adapter.UsageProviderReported {
		in = out.Usage.TokensIn + out.Usage.CacheReadTokens + out.Usage.CacheWriteTokens
		outT = out.Usage.TokensOut
	}

	cost := r.costOf(out)
	if in+outT > 0 {
		_ = r.deps.Budgets.Reconcile(ctx, res, in, outT, costMicros(cost))
	} else {
		_ = r.deps.Budgets.Release(ctx, res)
	}

	if r.deps.Meter == nil {
		return
	}
	attempts := make([]metering.Attempt, len(out.Attempts))
	for i, a := range out.Attempts {
		attempts[i] = a.Attempt
	}
	rec := &metering.Record{
		RequestID:   req.RequestID,
		TraceID:     req.TraceID,
		Class:       metering.ClassModel,
		WorkspaceID: req.WorkspaceID,
		ProjectID:   req.ProjectID,
		Release:     req.Release,
		LeaseID:     req.LeaseID,
		UsageSource: usageSource(out),
		TokensIn:    out.Usage.TokensIn,
		TokensOut:   out.Usage.TokensOut,
		Attempts:    attempts,
		Cost:        cost,
		Enforcement: metering.Enforcement{
			Mode:         modeOf(doc),
			BudgetScopes: scopeNames(res),
			Failover:     out.Failover,
		},
	}
	rec.Provider, rec.Model, rec.Region = r.winner(out)
	r.deps.Meter.Emit(rec)
}

// winner returns the provider/model/region of the last usage-bearing
// attempt (the record's top-level attribution — the attempt lines carry
// the full story).
func (r *Router) winner(out *Result) (provider, model, region string) {
	for i := len(out.Attempts) - 1; i >= 0; i-- {
		a := out.Attempts[i]
		if a.TokensIn > 0 || a.TokensOut > 0 {
			return a.Provider, a.Model, ""
		}
	}
	if len(out.Attempts) > 0 {
		last := out.Attempts[len(out.Attempts)-1].Attempt
		return last.Provider, last.Model, ""
	}
	return "", "", ""
}

// costOf prices the summed usage at the winner's table (§5.5; no table →
// no cost).
func (r *Router) costOf(out *Result) *metering.Cost {
	if r.deps.Prices == nil || out.Usage.Source != adapter.UsageProviderReported {
		return nil
	}
	provider, model, _ := r.winner(out)
	if provider == "" {
		return nil
	}
	pt, ok := r.deps.Prices.Price(provider, model)
	if !ok {
		return nil
	}
	ad, ok := r.deps.Registry.Get(provider)
	if !ok {
		return nil
	}
	cb, err := ad.CostBasis(out.Usage, adapter.ModelRef{Provider: provider, Model: model}, pt)
	if err != nil {
		return nil
	}
	return &metering.Cost{Currency: cb.Currency, AmountMicros: cb.AmountMicros, PriceTableVersion: cb.PriceTableVersion}
}

func costMicros(c *metering.Cost) int64 {
	if c == nil {
		return 0
	}
	return c.AmountMicros
}

func usageSource(out *Result) string {
	if out.Usage.Source == adapter.UsageProviderReported {
		return string(adapter.UsageProviderReported)
	}
	return string(adapter.UsageEstimated)
}

func modeOf(doc *policy.Document) string {
	if doc != nil && doc.Routing.Mode == "direct" {
		return "direct"
	}
	return "gateway"
}

func scopeNames(res *budget.Reservation) []string {
	out := make([]string, 0, len(res.Scopes))
	for _, sc := range res.Scopes {
		out = append(out, sc.Scope)
	}
	return out
}

// isFailoverStatus implements the §5.2 trigger set: 429 (or the OpenAI
// 529 overloaded), all 5xx, and 408. No other 4xx fails over.
func isFailoverStatus(status int) bool {
	return status == http.StatusTooManyRequests || status == 529 ||
		status == http.StatusRequestTimeout || status >= 500
}

// backoff returns the attempt's delay: 1 s ×4^(n-1) with ±10% jitter
// (§5.2). attempt is 1-based (first retry = 1).
func backoff(attempt int) time.Duration {
	d := time.Second
	for i := 1; i < attempt; i++ {
		d *= BackoffFactor
	}
	j := 1 + BackoffJitter*(2*rand.Float64()-1)
	return time.Duration(float64(d) * j)
}

// wait honors an injected sleeper (tests) or the real one.
func (r *Router) wait(ctx context.Context, d time.Duration) bool {
	if r.sleepFn != nil {
		return r.sleepFn(ctx, d)
	}
	return r.sleep(ctx, d)
}

// sleep waits d or reports ctx cancellation.
func (r *Router) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
