// Package server wires the agent/Studio-facing C8 surface
// (docs/design-gateway.md §5.1, §5.2): deny-by-default lease authn, the
// model-routing endpoints, MCP egress, A2A forwarding, and RFC 9457
// problem+json errors with the gateway's problem types. Every response
// carries X-Request-Id for correlation with request_log and metering.
//
// The ops listener (healthz/readyz/metrics) is separate — it must never
// depend on the authn or policy stack.
package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/a2a"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/exchange"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/mcp"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/outbox"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/router"
)

// ProblemTypePrefix is the gateway's problem-type namespace (§5.1).
const ProblemTypePrefix = "https://weftplane.io/problems/"

// Lease is the resolved caller identity (lease-anchored, §5.1): the
// release the token was issued for, its workspace/project attribution,
// and the pre-resolved budget scopes the request enforces (§5.3: the
// workspace default arrives pre-resolved). Audiences and ExpiresAt
// carry the token's own grant set and expiry for introspection
// (/v1/leases/self); the resolver populates them from the verified
// claims.
type Lease struct {
	ReleaseRef    string
	ReleaseDigest string
	WorkspaceID   string
	ProjectID     string
	LeaseID       string
	RunID         string
	Release       metering.ReleaseRef
	Scopes        []budget.ScopeCap
	Audiences     []string
	ExpiresAt     time.Time
	// Concurrency caps (§7.5); zero takes router defaults.
	ConcurrencyReleaseCap   int
	ConcurrencyWorkspaceCap int
}

// hasAudience reports whether the lease's grant set includes the surface
// audience. Audiences carry the token's prefixed claim form, so the
// comparison goes through the same AudiencePrefix the mint uses — a
// surface gate must never match a raw-name lookalike.
func (l *Lease) hasAudience(audience string) bool {
	for _, a := range l.Audiences {
		if a == lease.AudiencePrefix+audience {
			return true
		}
	}
	return false
}

// studioGrants reports whether the lease's studio audiences carry the
// §5.10 data-path grant for the surface: the run lease (wp:sbx:{runId})
// presents for infer and the MCP proxy, the judge lease
// (wp:studio:{workspace}) for infer only. Claims are classified with
// the mint-side grammar (internal/exchange) — a claim that is not a
// validated studio shape grants nothing here (prefixed surface claims,
// malformed shapes, and lookalikes deny).
func (l *Lease) studioGrants(audience string) bool {
	for _, a := range l.Audiences {
		switch exchange.StudioAudienceClass(a) {
		case exchange.StudioClassRun:
			if audience == "model" || audience == "mcp" {
				return true
			}
		case exchange.StudioClassWorkspace:
			if audience == "model" {
				return true
			}
		}
	}
	return false
}

// LeaseResolver anchors every request: the bearer token is the only
// identity source. A nil resolver denies everything (deny-by-default
// wiring; the JWKS-backed validator is the production authn path).
type LeaseResolver interface {
	Resolve(ctx context.Context, token string) (*Lease, error)
}

// A2AResolver maps an allowlisted peer to its gateway ingress endpoint.
// Endpoints come from the operator-configured peer registry
// (WFP_A2A_PEERS); nil or an unknown peer fails closed
// (a2a-peer-not-allowed, never a silent misroute).
type A2AResolver interface {
	Resolve(peer policy.A2APeer) (url string, inCluster bool, err error)
}

// IdempotencyStore is the durable dedup seam (outbox.Store when
// Postgres is wired; nil = header accepted but uninterpreted, per the
// openapi contract for the no-Postgres posture).
type IdempotencyStore interface {
	ClaimIdempotent(ctx context.Context, keyHash, requestHash []byte, leaseID string) (*outbox.Replay, error)
	CompleteIdempotent(ctx context.Context, keyHash []byte, status int, body []byte, contentType string) error
	ReleaseIdempotent(ctx context.Context, keyHash []byte) error
}

// Config wires the server.
type Config struct {
	Router   *router.Router
	MCP      *mcp.Proxy
	A2A      *a2a.Proxy
	A2APeers A2AResolver
	Resolver LeaseResolver
	// JWKS is the precomputed public key set served at
	// /.well-known/jwks.json (§5.8); nil keeps the not-implemented stub
	// (no keyset configured → nothing to publish).
	JWKS json.RawMessage
	// Exchanger implements POST /v1/token/exchange (§5.8.5, the
	// internal/exchange service when lease keys are wired); nil keeps
	// the not-implemented stub.
	Exchanger Exchanger
	// StudioAuth validates the budget-register surface's credential
	// (§5.5) — the exchange service when lease keys are wired; nil keeps
	// the not-implemented stub.
	StudioAuth StudioAuthenticator
	// Runs is the per-run budget registry (§5.5); nil keeps the
	// budget-registry-unavailable refusal.
	Runs *budget.RunBudgets
	// BudgetCeiling* is the deployment budget ceiling (§4.4) the
	// registered caps clamp against — the single clamp authority. Zero
	// on a dimension defers to the proposed cap (unconfigured).
	BudgetCeilingTokens     int64
	BudgetCeilingCostMicros int64
	// Idempotency enables the §5.1/§5.2 dedup on the non-streaming
	// completion endpoint. Nil = the header passes through uninterpreted.
	Idempotency IdempotencyStore
	// MaxBodyBytes bounds request bodies; zero takes 32 MiB.
	MaxBodyBytes int64
	// ExchangeRateLimit caps token-exchange attempts per source per
	// minute (the endpoint is unauthenticated by design; each live
	// attempt costs a TokenReview call). Zero takes 10.
	ExchangeRateLimit int
}

// Server is the agent-facing HTTP surface. Safe for concurrent use.
type Server struct {
	cfg      Config
	mux      *http.ServeMux
	xlimiter *exchangeLimiter
}

// New builds the server and its routes (C8 shape, §5.1).
func New(cfg Config) *Server {
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = 32 << 20
	}
	s := &Server{cfg: cfg, xlimiter: newExchangeLimiter(cfg.ExchangeRateLimit)}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/token/exchange", s.handleExchange)
	mux.HandleFunc("POST /v1/budgets/register", s.handleBudgetRegister)
	mux.HandleFunc("GET /v1/leases/self", s.requireLease("", s.handleLeasesSelf))
	mux.HandleFunc("POST /v1/infer", s.requireLeaseStudio("model", s.idempotent(s.handleInfer)))
	mux.HandleFunc("POST /v1/providers/{provider}/{path...}", s.requireLease("model", s.handlePassthrough))
	mux.HandleFunc("POST /v1/mcp/{workspace}/{name}/{digest}/{mcpPath...}", s.requireLeaseStudio("mcp", s.handleMCP))
	mux.HandleFunc("GET /v1/mcp/{workspace}/{name}/{digest}/{mcpPath...}", s.requireLeaseStudio("mcp", s.handleMCP))
	mux.HandleFunc("POST /v1/a2a", s.requireLease("a2a", s.handleA2A))
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	s.mux = mux
	return s
}

// ServeHTTP implements http.Handler. X-Request-Id is honored from the
// caller or generated; traceparent rides through unmodified (W3C
// propagation).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := r.Header.Get("X-Request-Id")
	if requestID == "" {
		requestID = newRequestID()
	}
	w.Header().Set("X-Request-Id", requestID)
	s.mux.ServeHTTP(w, r)
}

// requireLease enforces deny-by-default authn: no resolver or a failed
// resolution is 401 lease-invalid (§5.1), never an anonymous pass-through.
// A non-empty audience binds the route to one surface of the token's
// grant set (§5.8): the mcp audience cannot drive /v1/infer, and so on —
// 403 audience-not-granted. The empty string leaves the route unscoped
// (only /v1/leases/self, which introspects the caller's own grant).
func (s *Server) requireLease(audience string, next func(w http.ResponseWriter, r *http.Request, l *Lease)) http.HandlerFunc {
	return s.requireLeaseCheck(audience, (*Lease).hasAudience, next)
}

// requireLeaseStudio is requireLease with the §5.10 studio data-path
// grants folded into the surface check: the run lease additionally
// presents for the model and mcp surfaces, the judge lease for model
// only. Studio audiences grant nothing else (a2a, the provider
// passthrough, and internal surfaces stay claim-gated), and prefixed
// surface claims keep the exact §5.8 semantics.
func (s *Server) requireLeaseStudio(audience string, next func(w http.ResponseWriter, r *http.Request, l *Lease)) http.HandlerFunc {
	return s.requireLeaseCheck(audience, func(l *Lease, aud string) bool {
		return l.hasAudience(aud) || l.studioGrants(aud)
	}, next)
}

func (s *Server) requireLeaseCheck(audience string, granted func(*Lease, string) bool, next func(w http.ResponseWriter, r *http.Request, l *Lease)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.Resolver == nil {
			writeProblem(w, http.StatusUnauthorized, "lease-invalid", "Lease invalid", "no lease validator configured")
			return
		}
		token := bearerToken(r.Header.Get("Authorization"))
		if token == "" {
			writeProblem(w, http.StatusUnauthorized, "lease-invalid", "Lease invalid", "missing bearer token")
			return
		}
		l, err := s.cfg.Resolver.Resolve(r.Context(), token)
		if err != nil || l == nil {
			writeProblem(w, http.StatusUnauthorized, "lease-invalid", "Lease invalid", "token not resolved to a lease")
			return
		}
		if audience != "" && !granted(l, audience) {
			writeProblem(w, http.StatusForbidden, "audience-not-granted", "Audience not granted",
				fmt.Sprintf("this surface requires the %q audience", audience))
			return
		}
		next(w, r, l)
	}
}

func (s *Server) notImplemented(detail string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeProblem(w, http.StatusNotImplemented, "not-implemented", "Not implemented", detail)
	}
}

// idempotent applies the durable dedup to the non-streaming
// completion endpoint (§5.1: Idempotency-Key replays the recorded
// response without a second provider call). Streaming requests and
// keyless requests pass through untouched; the key is scoped to the
// resolved lease so one caller's key can never replay another's result.
// A store failure fails open (a duplicate provider call is a cost, not
// a safety issue — dedup must never take down the request path), and
// responses beyond MaxBodyBytes forfeit dedup rather than truncating a
// stored result.
func (s *Server) idempotent(next func(w http.ResponseWriter, r *http.Request, l *Lease)) func(w http.ResponseWriter, r *http.Request, l *Lease) {
	return func(w http.ResponseWriter, r *http.Request, l *Lease) {
		if s.cfg.Idempotency == nil {
			next(w, r, l)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		if key == "" || l.LeaseID == "" {
			// An empty lease id would collapse all such callers into one
			// shared keyspace — cross-lease replay. Bypass dedup.
			next(w, r, l)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
		if err != nil {
			writeProblem(w, http.StatusRequestEntityTooLarge, "bad-request", "Bad request", "body exceeds the configured limit")
			return
		}
		if topLevelBool(body, "stream") {
			// Streaming responses are not replayable as a stored
			// status+body (§5.1 scopes dedup to the non-streaming
			// completion endpoint).
			r.Body = io.NopCloser(bytes.NewReader(body))
			next(w, r, l)
			return
		}
		keyHash := idempotencyKeyHash(key, l.LeaseID, r.Method, r.URL.Path)
		reqHash := sha256.Sum256(body)
		replay, err := s.cfg.Idempotency.ClaimIdempotent(r.Context(), keyHash, reqHash[:], l.LeaseID)
		if err != nil {
			switch {
			case errors.Is(err, outbox.ErrKeyReuse):
				writeProblem(w, http.StatusUnprocessableEntity, "idempotency-key-reuse",
					"Idempotency key reused", "key is held by a different request")
			case errors.Is(err, outbox.ErrInFlight):
				writeProblem(w, http.StatusConflict, "idempotency-in-flight",
					"Identical request still in flight", "retry with the same key later")
			default:
				// Store unavailable: proceed undeduped rather than fail the
				// request on a best-effort correctness feature.
				r.Body = io.NopCloser(bytes.NewReader(body))
				next(w, r, l)
			}
			return
		}
		if replay != nil {
			if replay.ContentType != "" {
				w.Header().Set("Content-Type", replay.ContentType)
			}
			w.WriteHeader(replay.Status)
			_, _ = w.Write(replay.Body)
			return
		}
		cw := &captureWriter{ResponseWriter: w, limit: int(s.cfg.MaxBodyBytes)}
		r.Body = io.NopCloser(bytes.NewReader(body))
		next(cw, r, l)
		// Settle/release ride WithoutCancel: the client disconnecting
		// must not strand an unsettled claim (same key 409s for the TTL).
		settleCtx := context.WithoutCancel(r.Context())
		if cw.status == 0 || cw.overflow {
			// Nothing written (handler panicked; the server recovers) or
			// the response exceeded the capture cap — no stored result;
			// drop the claim so the key stays usable.
			_ = s.cfg.Idempotency.ReleaseIdempotent(settleCtx, keyHash)
			return
		}
		if cw.status == http.StatusTooManyRequests {
			// Per-replica rate-limit rejections stand — they are
			// not deduped, so the claim is dropped and the key is
			// immediately retryable.
			_ = s.cfg.Idempotency.ReleaseIdempotent(settleCtx, keyHash)
			return
		}
		_ = s.cfg.Idempotency.CompleteIdempotent(settleCtx, keyHash, cw.status, cw.buf.Bytes(), cw.contentType)
	}
}

// idempotencyKeyHash scopes the raw key to (lease, method, path) — the
// same decomposition as core's idempotencyScope, with the lease as the
// principal (§5.1: the workspace segment lives in the path here).
func idempotencyKeyHash(key, leaseID, method, path string) []byte {
	var b bytes.Buffer
	for _, part := range []string{key, leaseID, method, path} {
		b.WriteString(part)
		b.WriteByte(0)
	}
	sum := sha256.Sum256(b.Bytes())
	return sum[:]
}

// captureWriter records the status, content type, and body of the
// proxied response for settlement while forwarding everything live
// (§5.2 replay stores the recorded response; the caller sees it
// unchanged). Capture stops at the limit and flags overflow — a
// partially buffered body must never be settled.
type captureWriter struct {
	http.ResponseWriter
	status      int
	contentType string
	limit       int
	overflow    bool
	buf         bytes.Buffer
	wroteHeader bool
}

func (c *captureWriter) WriteHeader(code int) {
	if !c.wroteHeader {
		c.status = code
		c.contentType = c.Header().Get("Content-Type")
		c.wroteHeader = true
	}
	c.ResponseWriter.WriteHeader(code)
}

func (c *captureWriter) Write(p []byte) (int, error) {
	if !c.wroteHeader {
		c.status = http.StatusOK
		c.contentType = c.Header().Get("Content-Type")
		c.wroteHeader = true
	}
	if c.limit > 0 && !c.overflow {
		if n := c.buf.Len() + len(p); n > c.limit {
			c.overflow = true
			c.buf.Reset()
		} else {
			c.buf.Write(p)
		}
	}
	return c.ResponseWriter.Write(p)
}

// handleInfer implements POST /v1/infer (§5.3): the neutral shape is
// routed through the policy-filtered failover chain.
func (s *Server) handleInfer(w http.ResponseWriter, r *http.Request, l *Lease) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	infer, err := parseInfer(body)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", err.Error())
		return
	}
	req := s.routingRequest(w, r, l)
	if scopes, ok := s.runScopes(w, l); !ok {
		return
	} else if scopes != nil {
		req.Scopes = scopes
	}
	req.Infer = infer

	sink, stream := s.sinkFor(w, infer.Stream)
	out, err := s.cfg.Router.Route(r.Context(), req, sink)
	if err != nil {
		if stream {
			// Headers already went out: the failure rides the stream as a
			// final problem event (visible, never resumed).
			streamProblem(w, r, err)
			return
		}
		s.routeProblem(w, r, err)
		return
	}
	if stream {
		return // pumped
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(out.Response.StatusCode)
	_, _ = w.Write(out.Response.Body)
}

// handlePassthrough implements POST /v1/providers/{provider}/{path}
// (§5.2): the body is forwarded provider-shaped, interpreted only for
// the allowlist check and usage extraction.
func (s *Server) handlePassthrough(w http.ResponseWriter, r *http.Request, l *Lease) {
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	req := s.routingRequest(w, r, l)
	if scopes, ok := s.runScopes(w, l); !ok {
		return
	} else if scopes != nil {
		req.Scopes = scopes
	}
	req.Passthrough = &router.Passthrough{
		Provider: r.PathValue("provider"),
		Path:     r.PathValue("path"),
		Query:    r.URL.RawQuery,
		Body:     body,
		Stream:   topLevelBool(body, "stream"),
	}

	out, err := s.cfg.Router.Route(r.Context(), req, nil)
	if err != nil {
		s.routeProblem(w, r, err)
		return
	}
	if ct := out.Response.Headers.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	} else {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(out.Response.StatusCode)
	_, _ = w.Write(out.Response.Body)
}

// handleMCP implements the MCP gateway surface (§5.6): the (workspace,
// name, digest) pin from the path, payload forwarded verbatim.
func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request, l *Lease) {
	ws := r.PathValue("workspace")
	if ws != l.WorkspaceID {
		// Strict match: a lease with an empty workspace can never pass —
		// the policy allowlist alone must not be the only gate (§5.6).
		writeProblem(w, http.StatusForbidden, "mcp-not-allowed", "MCP server not allowlisted", "path workspace does not match the lease")
		return
	}
	if s.cfg.MCP == nil {
		writeProblem(w, http.StatusNotImplemented, "not-implemented", "Not implemented", "MCP egress is not configured")
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	req := &mcp.Request{
		RequestID:   requestIDOf(w),
		TraceID:     r.Header.Get("traceparent"),
		WorkspaceID: l.WorkspaceID,
		ProjectID:   l.ProjectID,
		LeaseID:     l.LeaseID,
		Release:     l.Release,
		Workspace:   ws,
		Name:        r.PathValue("name"),
		Digest:      r.PathValue("digest"),
		Method:      r.Method,
		Path:        r.PathValue("mcpPath"),
		Query:       r.URL.RawQuery,
		Body:        body,
	}
	resp, err := s.cfg.MCP.Do(r.Context(), req)
	if err != nil {
		s.mcpProblem(w, err)
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "Mcp-Session-Id"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	s.pump(w, resp.Body)
}

// handleA2A implements POST /v1/a2a (§5.7): lease-anchored origin,
// default-deny peer, hop guard, origin-budget attribution.
func (s *Server) handleA2A(w http.ResponseWriter, r *http.Request, l *Lease) {
	if s.cfg.A2A == nil {
		writeProblem(w, http.StatusNotImplemented, "not-implemented", "Not implemented", "A2A forwarding is not configured")
		return
	}
	if s.cfg.A2APeers == nil {
		writeProblem(w, http.StatusForbidden, "a2a-peer-not-allowed", "Peer not allowlisted", "peer registry is not configured")
		return
	}
	body, ok := s.readBody(w, r)
	if !ok {
		return
	}
	originContext := r.Header.Get(a2a.OriginContextHeader)
	hops := 0
	if originContext != "" {
		if r.Header.Get(a2a.OriginDigestHeader) != l.ReleaseDigest || r.Header.Get(a2a.OriginLeaseHeader) != l.LeaseID {
			writeProblem(w, http.StatusUnauthorized, "lease-invalid", "Lease invalid", "the signed origin context does not match the origin lease headers")
			return
		}
		parsed, err := strconv.Atoi(r.Header.Get(a2a.HopHeader))
		if err != nil || parsed < 0 {
			writeProblem(w, http.StatusUnauthorized, "lease-invalid", "Lease invalid", "the signed origin context carries no valid hop count")
			return
		}
		hops = parsed
	}
	peer := policy.A2APeer{
		Workspace: r.Header.Get(a2a.PeerWorkspaceHeader),
		Release:   r.Header.Get(a2a.PeerReleaseHeader),
		Digest:    r.Header.Get(a2a.PeerDigestHeader),
	}
	target, inCluster, err := s.cfg.A2APeers.Resolve(peer)
	if err != nil {
		writeProblem(w, http.StatusForbidden, "a2a-peer-not-allowed", "Peer not allowlisted", err.Error())
		return
	}
	f := &a2a.Forward{
		RequestID:       requestIDOf(w),
		TraceID:         r.Header.Get("traceparent"),
		OriginToken:     bearerToken(r.Header.Get("Authorization")),
		OriginContext:   originContext,
		Peer:            peer,
		Hops:            hops,
		Scopes:          l.Scopes,
		TargetURL:       target,
		TargetInCluster: inCluster,
		Body:            body,
	}
	resp, attr, err := s.cfg.A2A.Forward(r.Context(), f)
	if err != nil {
		s.a2aProblem(w, err)
		return
	}
	defer resp.Body.Close()
	// Origin-budget attribution: the hop's usage rides the origin.
	if attr.Reported {
		w.Header().Set(a2a.UsageInHeader, strconv.FormatInt(attr.TokensIn, 10))
		w.Header().Set(a2a.UsageOutHeader, strconv.FormatInt(attr.TokensOut, 10))
	}
	w.WriteHeader(resp.StatusCode)
	s.pump(w, resp.Body)
}

// runScopes resolves the §5.5 per-run budget scopes for a run-lease
// request: the registry is the single clamp authority and the token
// carries no scopes, so the lease's run claim drives the lookup at dial
// time — the judge lease (same run, grader-suffixed) draws from the
// same budget. Unknown/closed runs fail closed. A non-run lease (or a
// server without the registry) proceeds scopeless: the compiled
// document's own caps govern, as they always have.
func (s *Server) runScopes(w http.ResponseWriter, l *Lease) ([]budget.ScopeCap, bool) {
	if l.RunID == "" || s.cfg.Runs == nil {
		return nil, true
	}
	scopes, err := s.cfg.Runs.Scopes(l.RunID)
	if err != nil {
		writeProblem(w, http.StatusTooManyRequests, "budget-unavailable", "Budget unavailable", "the run's budget is not resolvable")
		return nil, false
	}
	return scopes, true
}

func (s *Server) routingRequest(w http.ResponseWriter, r *http.Request, l *Lease) *router.Request {
	return &router.Request{
		RequestID:               requestIDOf(w),
		TraceID:                 r.Header.Get("traceparent"),
		ReleaseRef:              l.ReleaseRef,
		ReleaseDigest:           l.ReleaseDigest,
		WorkspaceID:             l.WorkspaceID,
		ProjectID:               l.ProjectID,
		LeaseID:                 l.LeaseID,
		Release:                 l.Release,
		Scopes:                  l.Scopes,
		ConcurrencyReleaseCap:   l.ConcurrencyReleaseCap,
		ConcurrencyWorkspaceCap: l.ConcurrencyWorkspaceCap,
	}
}

func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
	if err != nil {
		writeProblem(w, http.StatusRequestEntityTooLarge, "bad-request", "Bad request", "body exceeds the configured limit")
		return nil, false
	}
	return body, true
}

// sinkFor returns a streaming sink over the response writer (SSE
// re-framing, §5.2) and whether the request is a stream.
func (s *Server) sinkFor(w http.ResponseWriter, stream bool) (router.ChunkSink, bool) {
	if !stream {
		return nil, false
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	return &sseSink{w: w}, true
}

type sseSink struct{ w http.ResponseWriter }

func (s *sseSink) WriteChunk(data []byte) error {
	if _, err := fmt.Fprintf(s.w, "data: %s\n\n", data); err != nil {
		return err
	}
	if f, ok := s.w.(http.Flusher); ok {
		f.Flush()
	}
	return nil
}

// pump copies a raw upstream body to the client (MCP/A2A streaming),
// flushing per chunk for SSE shapes.
func (s *Server) pump(w http.ResponseWriter, body io.Reader) {
	buf := make([]byte, 32<<10)
	flusher, _ := w.(http.Flusher)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}

// requestIDOf reads the correlation id ServeHTTP stamped on the
// response (incoming or generated).
func requestIDOf(w http.ResponseWriter) string { return w.Header().Get("X-Request-Id") }

func bearerToken(h string) string {
	t, ok := strings.CutPrefix(h, "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(t)
}

// topLevelBool extracts a top-level JSON boolean (the stream flag)
// without interpreting the rest of the payload.
func topLevelBool(body []byte, key string) bool {
	var wire map[string]json.RawMessage
	if json.Unmarshal(body, &wire) != nil {
		return false
	}
	var b bool
	return json.Unmarshal(wire[key], &b) == nil && b
}

// streamProblem emits the mapped problem as a final SSE data event
// (the sanitized summary — the same rule as routeProblem).
func streamProblem(w http.ResponseWriter, r *http.Request, err error) {
	status, slug, title, detail, details := problemForRoute(err)
	pb, _ := json.Marshal(problem{
		Type: ProblemTypePrefix + slug, Title: title, Status: status,
		Detail: detail, RequestID: requestIDOf(w), Details: details,
	})
	_, _ = fmt.Fprintf(w, "data: %s\n\n", pb)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}
