// Package a2a implements the agent-to-agent forwarding surface
// (docs/design-gateway.md §5.7): lease-anchored origin validation,
// signed origin-context minting/verification and hop propagation,
// default-deny peer allowlists resolved against the origin release's
// compiled policy, the maxHops loop guard, and origin-budget
// attribution — usage a hop causes is charged to the originating
// release's run-scope budget and metered under its identity, never the
// hop's.
package a2a

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
)

// HopHeader carries the hop count between gateways (loop guard).
const HopHeader = "X-WFP-Hops"

// Peer identity headers travel on every hop; the receiving Gateway
// re-resolves the identity against its own WFP_A2A_PEERS registry and
// rechecks the origin policy and hop guard.
const (
	PeerWorkspaceHeader = "X-WFP-Peer-Workspace"
	PeerReleaseHeader   = "X-WFP-Peer-Release"
	PeerDigestHeader    = "X-WFP-Peer-Digest"
)

// Origin context headers: the Gateway-signed context is authoritative;
// the plain digest/lease rows mirror its origin identity for inspection
// and are checked against the resolved origin lease.
const (
	OriginContextHeader = "X-WFP-Origin-Context"
	OriginDigestHeader  = "X-WFP-Origin-Digest"
	OriginLeaseHeader   = "X-WFP-Origin-Lease"
)

// Usage headers carry a hop's reported token consumption back to the
// origin for budget attribution (§5.7 origin-budget attribution; the
// structured payload rides the metering records).
const (
	UsageInHeader  = "X-WFP-Usage-In"
	UsageOutHeader = "X-WFP-Usage-Out"
)

// Proxy errors — the server maps them onto RFC 9457 problems (§5.1).
var (
	ErrOriginInvalid     = errors.New("a2a: origin lease invalid")       // 401 lease-invalid
	ErrPeerDenied        = errors.New("a2a: peer not allowlisted")       // 403 a2a-peer-not-allowed
	ErrLoopExceeded      = errors.New("a2a: hop limit exceeded")         // 403 a2a-loop-exceeded
	ErrBudgetExceeded    = errors.New("a2a: origin budget exceeded")     // 429 budget-exceeded (§5.7 pre-request refusal)
	ErrBudgetUnavailable = errors.New("a2a: budget unavailable")         // 429 budget-unavailable (fail closed)
	ErrPolicyUnavailable = errors.New("a2a: policy unavailable")         // 429 policy-unavailable (fail closed)
	ErrOriginUnavailable = errors.New("a2a: origin context unavailable") // 503 origin-context-unavailable
	ErrBadTarget         = errors.New("a2a: peer target not permitted")  // 400/502
	ErrUpstream          = errors.New("a2a: peer unreachable")           // 502
)

// Origin is the lease-anchored caller identity.
type Origin struct {
	ReleaseRef    string
	ReleaseDigest string
	Release       metering.ReleaseRef
	WorkspaceID   string
	ProjectID     string
	LeaseID       string
}

// LeaseValidator anchors the origin: the caller's lease token is the
// only source of the origin identity (never caller-asserted strings).
// The server provides the real validator (JWKS-backed); tests
// inject fakes.
type LeaseValidator interface {
	ValidateOrigin(ctx context.Context, token string) (*Origin, error)
}

// Forward is one hop request.
type Forward struct {
	RequestID string
	TraceID   string
	// OriginToken is the caller's lease token (validated, not parsed).
	OriginToken string
	// OriginContext is the signed context carried by an upstream hop;
	// empty means the request is hop 1 from the caller.
	OriginContext string
	// Peer is the requested target identity — resolved against the
	// origin's compiled policy (default deny).
	Peer policy.A2APeer
	// Hops is the incoming hop count (0 for the origin's own request).
	Hops int
	// Scopes carries pre-resolved budget caps (§5.3); when empty the
	// origin document's compiled budget supplies the enforced scopes. The
	// hop's spend is charged against the ORIGIN's budget.
	Scopes []budget.ScopeCap
	// TargetURL is the peer's gateway ingress endpoint, resolved by the
	// server from the peer release reference. The identity pin above is
	// authoritative, this is
	// transport only.
	TargetURL       string
	TargetInCluster bool
	Method          string
	Body            []byte
}

// Attribution carries the hop's usage back to the origin's budget.
type Attribution struct {
	TokensIn  int64
	TokensOut int64
	Reported  bool
}

// Deps wire the forwarder.
type Deps struct {
	Policies  *policy.Cache
	Validator LeaseValidator
	// Budgets enforces the origin's run-scope budget (§5.7); nil fails
	// closed with budget-unavailable — a hop is never unpriced.
	Budgets *budget.Engine
	// SSRFClient enforces the SSRF-checked dialer for non-in-cluster targets;
	// in-cluster targets (same-cluster peer gateways) use PlainClient.
	SSRFClient  *http.Client
	PlainClient *http.Client
	Meter       *metering.Emitter
	// Origins mints the next-hop signed origin context and verifies any
	// inbound one; nil fails closed.
	Origins *lease.OriginCodec
}

// Proxy forwards A2A hops. Safe for concurrent use.
type Proxy struct {
	deps Deps
}

// New builds the proxy.
func New(d Deps) *Proxy { return &Proxy{deps: d} }

// Forward validates and proxies one hop, returning the peer's response
// (body unread — the server pipes it) and the usage attribution for the
// origin's budget reconcile.
func (p *Proxy) Forward(ctx context.Context, f *Forward) (*http.Response, *Attribution, error) {
	origin, err := p.deps.Validator.ValidateOrigin(ctx, f.OriginToken)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrOriginInvalid, err)
	}

	incomingHops := f.Hops
	if f.OriginContext != "" {
		if p.deps.Origins == nil {
			return nil, nil, fmt.Errorf("%w: no origin verifier configured", ErrOriginUnavailable)
		}
		claims, err := p.deps.Origins.Verify(f.OriginContext)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: origin context signature invalid", ErrOriginInvalid)
		}
		if !originMatchesClaims(origin, claims) || claims.Hops != f.Hops {
			return nil, nil, fmt.Errorf("%w: origin context does not match lease and hop headers", ErrOriginInvalid)
		}
		incomingHops = claims.Hops
	}

	doc, err := p.deps.Policies.Get(ctx, origin.ReleaseDigest)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrPolicyUnavailable, err)
	}

	// Loop guard: the forwarded hop count is the incoming count +1,
	// bounded by the origin's compiled policy (default 2). The incoming
	// count is client-controlled: negatives are refused outright (a chain
	// could decrement forever), and the bound is checked pre-increment —
	// an overflow past MaxInt64 would wrap negative and pass a
	// post-increment comparison.
	if incomingHops < 0 {
		return nil, nil, fmt.Errorf("%w: invalid negative hop count %d", ErrLoopExceeded, incomingHops)
	}
	if incomingHops >= doc.MaxHops() {
		return nil, nil, fmt.Errorf("%w: hop %d exceeds maxHops %d", ErrLoopExceeded, incomingHops+1, doc.MaxHops())
	}
	next := incomingHops + 1

	// Peer allowlist: default deny, resolved against the origin's
	// policy — the caller-asserted peer must match a compiled entry.
	if !doc.A2APeerAllowed(f.Peer) {
		return nil, nil, ErrPeerDenied
	}

	client, err := p.clientFor(f)
	if err != nil {
		return nil, nil, err
	}

	originContext, err := p.mintContext(origin, next)
	if err != nil {
		return nil, nil, err
	}

	scopes := f.Scopes
	if len(scopes) == 0 {
		// The resolver leaves lease Scopes empty; the origin document's
		// compiled budget is the enforced scope set.
		scopes = policyScopes(doc, origin)
	}

	// Origin-budget charge (§5.7): the hold is taken against the
	// origin's scopes BEFORE any downstream cost (budget-exceeded at
	// pre-request), then reconciled from the peer's reported usage —
	// meter==bill: only reported spend charges the origin.
	res, rerr := p.reserve(ctx, scopes, len(f.Body))
	if rerr != nil {
		return nil, nil, rerr
	}

	method := f.Method
	if method == "" {
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, f.TargetURL, bytes.NewReader(f.Body))
	if err != nil {
		_ = p.deps.Budgets.Release(ctx, res)
		return nil, nil, fmt.Errorf("%w: %v", ErrBadTarget, err)
	}
	// The peer Gateway authenticates the forwarded origin lease with its
	// own resolver; the signed context proves the origin mapping.
	req.Header.Set("Authorization", "Bearer "+f.OriginToken)
	req.Header.Set(OriginContextHeader, originContext)
	req.Header.Set(OriginDigestHeader, origin.ReleaseDigest)
	req.Header.Set(OriginLeaseHeader, origin.LeaseID)
	req.Header.Set(PeerWorkspaceHeader, f.Peer.Workspace)
	req.Header.Set(PeerReleaseHeader, f.Peer.Release)
	req.Header.Set(PeerDigestHeader, f.Peer.Digest)
	req.Header.Set(HopHeader, strconv.Itoa(next))
	req.Header.Set("X-Request-Id", f.RequestID)
	if f.TraceID != "" {
		req.Header.Set("traceparent", f.TraceID)
	}

	resp, err := client.Do(req)
	if err != nil {
		_ = p.deps.Budgets.Release(ctx, res)
		return nil, nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	attr := parseAttribution(resp.Header)
	p.settle(ctx, res, attr)
	p.emit(origin, f, next, attr, resp.StatusCode, res)
	return resp, attr, nil
}

// reserve holds the origin's run-scope budget for the hop (§5.7). The
// estimate is the passthrough byte approximation with the 15% margin — a
// forwarded body is opaque to the hop gateway; the actual charge
// reconciles from the peer's reported usage headers.
func (p *Proxy) reserve(ctx context.Context, scopes []budget.ScopeCap, bodyLen int) (*budget.Reservation, error) {
	if p.deps.Budgets == nil {
		return nil, ErrBudgetUnavailable
	}
	if len(scopes) == 0 {
		// An empty enforced scope set is a miscompiled lease.
		return nil, ErrBudgetUnavailable
	}
	base := int64(bodyLen)/4 + 8
	res, err := p.deps.Budgets.Reserve(ctx, scopes, base+base/7)
	if err != nil {
		var denial budget.Denial
		if errors.As(err, &denial) {
			return nil, fmt.Errorf("%w: %w", ErrBudgetExceeded, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrBudgetUnavailable, err)
	}
	return res, nil
}

func originReleaseRef(o *Origin) string {
	if o.ReleaseRef != "" {
		return o.ReleaseRef
	}
	return o.Release.Cluster + "/" + o.Release.Namespace + "/" + o.Release.Name
}

func originMatchesClaims(o *Origin, c lease.OriginClaims) bool {
	return c.OriginLeaseID == o.LeaseID &&
		c.ReleaseDigest == o.ReleaseDigest &&
		c.ReleaseRef == originReleaseRef(o) &&
		c.WorkspaceID == o.WorkspaceID &&
		c.ProjectID == o.ProjectID
}

func (p *Proxy) mintContext(origin *Origin, hops int) (string, error) {
	if p.deps.Origins == nil {
		return "", fmt.Errorf("%w: no origin signer configured", ErrOriginUnavailable)
	}
	token, err := p.deps.Origins.Mint(lease.OriginClaims{
		OriginLeaseID: origin.LeaseID,
		ReleaseRef:    originReleaseRef(origin),
		ReleaseDigest: origin.ReleaseDigest,
		WorkspaceID:   origin.WorkspaceID,
		ProjectID:     origin.ProjectID,
		Hops:          hops,
	})
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrOriginUnavailable, err)
	}
	return token, nil
}

func policyScopes(doc *policy.Document, origin *Origin) []budget.ScopeCap {
	ref := originReleaseRef(origin)
	var out []budget.ScopeCap
	if doc.Budget.PerRunMaxTokens > 0 {
		out = append(out, budget.ScopeCap{Scope: budget.ScopeRelease + "/" + ref, Window: budget.WindowRun, Cap: doc.Budget.PerRunMaxTokens})
	}
	if doc.Budget.PerDayTokens > 0 {
		out = append(out, budget.ScopeCap{Scope: budget.ScopeRelease + "/" + ref, Window: budget.WindowDay, Cap: doc.Budget.PerDayTokens})
	}
	return out
}

// settle closes the hop's reservation: reconcile when the peer reported
// usage, release when it did not (unbilled).
func (p *Proxy) settle(ctx context.Context, res *budget.Reservation, attr *Attribution) {
	if p.deps.Budgets == nil || res == nil {
		return
	}
	if attr.Reported {
		_ = p.deps.Budgets.Reconcile(ctx, res, attr.TokensIn, attr.TokensOut, 0)
		return
	}
	_ = p.deps.Budgets.Release(ctx, res)
}

// clientFor picks the transport (same rule as the MCP proxy: in-cluster
// targets may be plain http because the identity pin is authoritative;
// everything else is https-only through the SSRF dialer).
func (p *Proxy) clientFor(f *Forward) (*http.Client, error) {
	if f.TargetInCluster {
		if p.deps.PlainClient == nil {
			return http.DefaultClient, nil
		}
		return p.deps.PlainClient, nil
	}
	if !strings.HasPrefix(f.TargetURL, "https://") {
		return nil, fmt.Errorf("%w: non-in-cluster peers are https-only", ErrBadTarget)
	}
	if p.deps.SSRFClient == nil {
		return nil, fmt.Errorf("%w: no SSRF transport configured", ErrBadTarget)
	}
	return p.deps.SSRFClient, nil
}

// parseAttribution reads the peer-reported usage headers.
func parseAttribution(h http.Header) *Attribution {
	in, errIn := strconv.ParseInt(h.Get(UsageInHeader), 10, 64)
	out, errOut := strconv.ParseInt(h.Get(UsageOutHeader), 10, 64)
	if errIn != nil && errOut != nil {
		return &Attribution{}
	}
	return &Attribution{TokensIn: in, TokensOut: out, Reported: true}
}

// emit writes the class=a2a record attributed to the ORIGIN release —
// the peer's tokens ride the origin's identity.
func (p *Proxy) emit(origin *Origin, f *Forward, hops int, attr *Attribution, status int, res *budget.Reservation) {
	if p.deps.Meter == nil {
		return
	}
	rec := &metering.Record{
		RequestID:   f.RequestID,
		TraceID:     f.TraceID,
		Class:       metering.ClassA2A,
		WorkspaceID: origin.WorkspaceID,
		ProjectID:   origin.ProjectID,
		Release:     origin.Release,
		LeaseID:     origin.LeaseID,
		Provider:    "a2a",
		Model:       f.Peer.Release,
		TokensIn:    attr.TokensIn,
		TokensOut:   attr.TokensOut,
		Attempts: []metering.Attempt{{
			Provider: f.Peer.Release,
			Model:    f.TargetURL,
			Status:   hopStatus(status),
		}},
		Enforcement: metering.Enforcement{Mode: "gateway", BudgetScopes: scopeNames(res)},
	}
	p.deps.Meter.Emit(rec)
}

func scopeNames(res *budget.Reservation) []string {
	if res == nil {
		return nil
	}
	out := make([]string, 0, len(res.Scopes))
	for _, sc := range res.Scopes {
		out = append(out, sc.Scope)
	}
	return out
}

func hopStatus(status int) string {
	if status >= 200 && status < 400 {
		return "ok"
	}
	return "failed"
}
