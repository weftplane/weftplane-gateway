// Package router implements the model-routing engine
// (docs/design-gateway.md §5.2, §6.1): resolved-routing candidates
// filtered by the compiled policy (constraint-checked failover), the
// per-provider retry/timeout budget, circuit breakers, and the
// meter==bill rule — every billed attempt is metered and charged.
//
// Streaming is pumped by the router so failover honors the
// only-before-first-token rule: the router owns the chunk loop;
// once a token reaches the client, failures are visible, never resumed.
package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/vault"
)

// Router errors — the server maps them onto RFC 9457 problems (§5.1 slugs).
var (
	ErrPolicyUnavailable   = policy.ErrUnavailable                   // 429 policy-unavailable
	ErrBudgetExceeded      = budget.ErrExceeded                      // 429 budget-exceeded (Denial in chain)
	ErrBudgetCostExceeded  = budget.ErrCostExceeded                  // 402-shaped cost variant
	ErrBudgetUnavailable   = budget.ErrUnavailable                   // 429 budget-unavailable
	ErrRateLimited         = budget.ErrRateLimited                   // 429 rate-limited
	ErrModelNotAllowed     = errors.New("router: model not allowed") // 403 model-not-allowed
	ErrNoCandidates        = errors.New("router: no eligible routing candidate")
	ErrProviderUnavailable = errors.New("router: provider unavailable") // 502 provider-unavailable
	ErrKeyUnavailable      = fmt.Errorf("router: %w", vault.ErrUnavailable)
	ErrBadRequest          = errors.New("router: malformed routing input") // 400
)

// Decision is the audited enforcement fact (§5.5 decision events).
type Decision struct {
	RequestID     string
	ReleaseDigest string
	Class         string
	Outcome       string // denied | failed_over | fail_closed
	Reason        string // rule/slug, e.g. "budget-exceeded", "policy-unavailable"
	Detail        map[string]any
}

// DecisionSink receives decisions (low volume; Core C11 consumes).
type DecisionSink interface {
	Record(ctx context.Context, d Decision)
}

// Request is one routing job. The server assembles it from the listener
// surface (passthrough vs infer) plus lease identity.
type Request struct {
	RequestID string
	TraceID   string

	ReleaseRef    string // "{cluster}/{namespace}/{name}"
	ReleaseDigest string
	WorkspaceID   string
	ProjectID     string
	LeaseID       string
	Release       metering.ReleaseRef

	// Passthrough carries a provider-shaped body (§5.2); Infer carries
	// the neutral shape. Exactly one is set.
	Passthrough *Passthrough
	Infer       *adapter.NeutralRequest

	// Scopes are pre-resolved project/workspace budget caps (§5.3: the
	// workspace default arrives pre-resolved from the workspace budget
	// policy); release-scoped caps come from the compiled document.
	Scopes []budget.ScopeCap

	// Concurrency caps (§5.4/§7.5; zero takes the defaults).
	ConcurrencyReleaseCap   int
	ConcurrencyWorkspaceCap int
}

// Passthrough is a provider-shaped routing input.
type Passthrough struct {
	Provider string // the surface's provider segment
	Path     string // under /v1/providers/{provider}/
	Query    string
	Body     []byte
	Stream   bool
}

// Candidate is one eligible routing target.
type Candidate struct {
	Provider string
	Model    string
	Region   string
}

// AttemptRecord is one dial's sanitized outcome (metering attempts[];
// every billed attempt appears — meter == bill).
type AttemptRecord struct {
	metering.Attempt
}

// Result is a completed routing job. Response is set for non-streaming
// calls (the provider body, forwarded verbatim); streaming calls have
// been pumped to the sink by the time Route returns.
type Result struct {
	Response *adapter.Response
	Usage    adapter.Usage
	Attempts []AttemptRecord
	// Failover is true when any candidate after the first was dialed.
	Failover bool
}

// ChunkSink receives streamed SSE data payloads. The router re-frames
// (§5.2 pass-through with usage extraction; data payloads forward
// byte-for-byte).
type ChunkSink interface {
	// WriteChunk forwards one data payload; a nil error means delivered
	// to the client — the first delivery ends failover.
	WriteChunk(data []byte) error
}

// Deps wire the engine.
type Deps struct {
	Registry    *adapter.Registry
	Policies    *policy.Cache
	Budgets     *budget.Engine
	Keys        vault.KeySource
	Meter       *metering.Emitter
	Prices      PriceSource
	Decisions   DecisionSink
	Concurrency *ConcurrencyGuard
	// Concurrency cap defaults (§7.5; zero takes DefaultConcurrentPer*).
	DefaultConcurrentReleaseCap   int
	DefaultConcurrentWorkspaceCap int
}

// PriceSource resolves the cost-basis table for a model (§5.5; absent
// tables mean records without cost).
type PriceSource interface {
	Price(provider, model string) (adapter.PriceTable, bool)
}

// Router is the routing engine. Safe for concurrent use.
type Router struct {
	deps     Deps
	breakers *Breakers
	now      func() time.Time
	sleepFn  func(ctx context.Context, d time.Duration) bool
}

// New builds a router.
func New(d Deps) *Router {
	return &Router{deps: d, breakers: NewBreakers(), now: time.Now}
}

// SetClock overrides the clock (tests).
func (r *Router) SetClock(now func() time.Time) { r.now = now }

// SetSleeper replaces the retry-backoff wait (tests — instant failover).
func (r *Router) SetSleeper(f func(ctx context.Context, d time.Duration) bool) {
	r.sleepFn = f
}

// Route executes one job: policy → eligibility → budget reserve →
// dial/failover loop → meter + reconcile. Streaming jobs pump through
// sink (first delivery ends failover). A Result is returned whenever at
// least one dial was attempted — even alongside an error — so the
// metering record carries the full attempts[] story.
func (r *Router) Route(ctx context.Context, req *Request, sink ChunkSink) (*Result, error) {
	doc, err := r.deps.Policies.Get(ctx, req.ReleaseDigest)
	if err != nil {
		r.decide(ctx, req, "fail_closed", "policy-unavailable", nil)
		return nil, ErrPolicyUnavailable
	}

	candidates, err := r.eligible(ctx, doc, req)
	if err != nil {
		return nil, err
	}

	estimate := r.estimate(req)
	if estimate <= 0 {
		return nil, ErrBadRequest
	}
	scopes := assembleScopes(doc, req)
	if len(scopes) == 0 {
		// A budget is never absent and never unlimited — a document
		// with no resolvable caps is a miscompile; fail closed.
		r.decide(ctx, req, "fail_closed", "budget-unavailable", nil)
		return nil, ErrBudgetUnavailable
	}

	if r.deps.Concurrency != nil {
		releaseCap := orDefault(req.ConcurrencyReleaseCap,
			orDefault(r.deps.DefaultConcurrentReleaseCap, DefaultConcurrentPerRelease))
		workspaceCap := orDefault(req.ConcurrencyWorkspaceCap,
			orDefault(r.deps.DefaultConcurrentWorkspaceCap, DefaultConcurrentPerWorkspace))
		done, err := r.deps.Concurrency.Acquire(req.ReleaseRef, req.WorkspaceID, releaseCap, workspaceCap)
		if err != nil {
			if r.deps.Budgets != nil {
				r.deps.Budgets.RecordRateLimited()
			}
			r.decide(ctx, req, "denied", "rate-limited", nil)
			return nil, ErrRateLimited
		}
		defer done()
	}

	res, err := r.deps.Budgets.Reserve(ctx, scopes, estimate)
	if err != nil {
		var denial budget.Denial
		if errors.As(err, &denial) {
			r.decide(ctx, req, "denied", "budget-exceeded", map[string]any{
				"scope": denial.Scope, "window": string(denial.Window),
			})
			return nil, fmt.Errorf("%w: %w", ErrBudgetExceeded, denial)
		}
		r.decide(ctx, req, "fail_closed", "budget-unavailable", nil)
		return nil, ErrBudgetUnavailable
	}

	out, err := r.dialLoop(ctx, req, doc, candidates, sink, res)
	r.settle(ctx, req, doc, out, res)
	return out, err
}

// eligible resolves the candidate chain: the policy's primary + fallbacks,
// each re-checked against allowlist ∩ residency. For /v1/infer the
// requested model must match a candidate (the compiled routing is
// authoritative); for passthrough a body model outside the allowlist
// denies (model-not-allowed).
func (r *Router) eligible(ctx context.Context, doc *policy.Document, req *Request) ([]Candidate, error) {
	if doc.Routing.Mode == "direct" {
		// Direct-mode releases route themselves; the Gateway only
		// meters. There is nothing to route here.
		r.decide(ctx, req, "denied", "direct-mode", nil)
		return nil, ErrNoCandidates
	}

	var out []Candidate
	appendCandidate := func(c policy.Candidate) {
		// A candidate refused by constraints is recorded, never
		// silently dropped.
		provider := c.Provider
		if provider == policy.GatewayProvider {
			// D10: the sandbox doc carries the definition's modelProfile
			// verbatim — provider "Gateway" is the platform pseudo-provider
			// whose upstream resolution is the Gateway's own, by model
			// family. An unmapped family refuses the candidate (recorded).
			resolved, ok := gatewayProviderFor(c.Model)
			if !ok {
				r.decide(ctx, req, "refused", "s2.4-candidate-refused", map[string]any{"provider": c.Provider, "model": c.Model, "reason": "gateway-model-unmapped"})
				return
			}
			provider = resolved
		}
		if _, known := r.deps.Registry.Get(provider); !known {
			r.decide(ctx, req, "refused", "s2.4-candidate-refused", map[string]any{"provider": c.Provider, "reason": "no-adapter"})
			return
		}
		if !doc.ProviderAllowed(provider) || !doc.RegionAllowed(c.Region) {
			r.decide(ctx, req, "refused", "s2.4-candidate-refused", map[string]any{"provider": c.Provider, "reason": "constraint"})
			return
		}
		out = append(out, Candidate{Provider: provider, Model: c.Model, Region: c.Region})
	}
	if doc.Routing.Primary != nil {
		appendCandidate(*doc.Routing.Primary)
	}
	for _, f := range doc.Routing.Fallbacks {
		appendCandidate(f)
	}
	if len(out) == 0 {
		r.decide(ctx, req, "denied", "model-not-allowed", nil)
		return nil, ErrNoCandidates
	}

	switch {
	case req.Infer != nil:
		if req.Infer.Model != "" && req.Infer.Model != out[0].Model {
			// The requested model must be allowlisted AND routed: promote
			// its candidate to primary, keeping the remaining order.
			idx := -1
			for i, c := range out {
				if c.Model == req.Infer.Model && doc.ModelAllowed(c.Model) {
					idx = i
					break
				}
			}
			if idx < 0 {
				r.decide(ctx, req, "denied", "model-not-allowed", map[string]any{"model": req.Infer.Model})
				return nil, ErrModelNotAllowed
			}
			out[0], out[idx] = out[idx], out[0]
		}
	case req.Passthrough != nil:
		if m := topLevelModel(req.Passthrough.Body); m != "" && !doc.ModelAllowed(m) {
			r.decide(ctx, req, "denied", "model-not-allowed", map[string]any{"model": m})
			return nil, ErrModelNotAllowed
		}
	}
	return out, nil
}

// topLevelModel extracts a top-level "model" string for allowlist
// enforcement — the minimal interpretation passthrough needs;
// anything deeper stays uninterpreted (§5.2).
func topLevelModel(body []byte) string {
	var wire struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return ""
	}
	return wire.Model
}

// gatewayProviderFor resolves the D10 pseudo-provider's upstream from
// the model family: the compiled-in adapters own the model namespaces
// they are named for (claude → Anthropic, gpt → OpenAI). Anything else
// is unmapped — the candidate refuses rather than guessing.
func gatewayProviderFor(model string) (string, bool) {
	switch {
	case strings.HasPrefix(model, "claude"):
		return adapter.ProviderAnthropic, true
	case strings.HasPrefix(model, "gpt"):
		return adapter.ProviderOpenAI, true
	default:
		return "", false
	}
}

// estimate computes the pre-dial §5.4 estimate: prompt_est + max_tokens.
func (r *Router) estimate(req *Request) int64 {
	if req.Infer != nil {
		return req.Infer.EstimateTokens() + int64(req.Infer.MaxTokens)
	}
	if req.Passthrough == nil {
		return 0
	}
	// Passthrough: conservative byte approximation with the 15% margin;
	// max_tokens extracted with the same top-level rule as allowlisting.
	maxTokens := int64(0)
	var wire struct {
		MaxTokens int64 `json:"max_tokens"`
	}
	if err := json.Unmarshal(req.Passthrough.Body, &wire); err == nil {
		maxTokens = wire.MaxTokens
	}
	base := int64(len(req.Passthrough.Body))/4 + 8
	return base + base/7 + maxTokens
}

// assembleScopes builds the enforced scope set (§6.2: ordered
// most-specific first): release-scoped caps from the compiled document,
// plus the caller's pre-resolved project/workspace caps. Zero-cap
// dimensions are skipped; the never-unlimited guard runs in Route
// on the empty set.
func assembleScopes(doc *policy.Document, req *Request) []budget.ScopeCap {
	var out []budget.ScopeCap
	if doc.Budget.PerRunMaxTokens > 0 {
		out = append(out, budget.ScopeCap{Scope: budget.ScopeRelease + "/" + req.ReleaseRef, Window: budget.WindowRun, Cap: doc.Budget.PerRunMaxTokens})
	}
	if doc.Budget.PerDayTokens > 0 {
		out = append(out, budget.ScopeCap{Scope: budget.ScopeRelease + "/" + req.ReleaseRef, Window: budget.WindowDay, Cap: doc.Budget.PerDayTokens})
	}
	return append(out, req.Scopes...)
}

func (r *Router) decide(ctx context.Context, req *Request, outcome, reason string, detail map[string]any) {
	if r.deps.Decisions == nil {
		return
	}
	r.deps.Decisions.Record(ctx, Decision{
		RequestID: req.RequestID, ReleaseDigest: req.ReleaseDigest,
		Class: string(metering.ClassModel), Outcome: outcome, Reason: reason, Detail: detail,
	})
}

func orDefault(v, d int) int {
	if v > 0 {
		return v
	}
	return d
}
