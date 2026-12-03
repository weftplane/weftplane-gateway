// Package exchange implements the §5.8.5 credential exchange: a bound
// Kubernetes service-account token (TokenReview, audience
// weftplane-gateway) becomes a lease-scoped token bound to a session
// lease for the principal. Errors are problem-typed and DISTINCT per
// credential kind: SA-token rejections are lease-invalid,
// a valid SA principal with no derivable attribution is
// attribution-unavailable, and non-JWT credentials (Core
// service-principal) are the fail-closed
// core-credential-unsupported stub until core's verification contract
// lands.
//
// Attribution for a session lease must be DERIVED, never declared —
// no source derives tenancy from an SA
// principal, so the mint path sits behind the TenancySource seam and
// the endpoint fails closed (after successful authn) until a source
// exists.
//
// Studio run-lease profile (§5.5, OQ-studio-04): the studio identity
// class mints exactly the two studio audience shapes (wp:sbx:{runId},
// wp:studio:{workspace}), verbatim on the token, with the optional
// origin object {runId, graderId} riding the claims for judge budget
// attribution. TTL is minted server-side (lease.TokenTTL) — client
// claims are never trusted for lifetime.
package exchange

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/leaseapi"
)

// saTokenAudience is the bound-SA-token audience (§5.8.5): the token
// must have been minted FOR the gateway.
const saTokenAudience = "weftplane-gateway"

// saPrincipalPrefix marks a TokenReview-authenticated service account
// (vs a user, which holds no session lease).
const saPrincipalPrefix = "system:serviceaccount:"

// Error is a problem-typed exchange failure; the 8443 handler maps it
// straight onto the problem+json shape.
type Error struct {
	Status int
	Slug   string
	Title  string
	Detail string
}

// Error implements error.
func (e *Error) Error() string { return e.Detail }

// Result is a successful exchange.
type Result struct {
	Token     string
	ExpiresAt time.Time
	Audiences []string
}

// TokenReviewClient is the authentication.k8s.io seam — the in-cluster
// clientset's TokenReviews() satisfies it; tests fake it.
type TokenReviewClient interface {
	Create(ctx context.Context, review *authenticationv1.TokenReview, opts metav1.CreateOptions) (*authenticationv1.TokenReview, error)
}

// TenancySource derives the session-lease attribution for an
// authenticated principal. No in-wave implementation exists: the
// core-credential verification contract is the expected
// carrier. Nil (or an erroring/empty source) → the SA path
// authenticates, then fails closed with attribution-unavailable.
type TenancySource interface {
	SessionTenant(ctx context.Context, principal string) (workspaceID, projectID string, err error)
}

// Origin is the optional judge/run attribution on an exchange request
// (§5.5, OQ-studio-04). Absent (nil) records nothing — wire-backward
// compatible. Origin grants are studio-class only: runIds and graders
// are allocated by studio-api, so no other principal can attribute
// across runs.
type Origin struct {
	RunID    string
	GraderID string
}

// Config builds a Service.
type Config struct {
	// Signers is the minting keyset; the first signs.
	Signers []*lease.Signer
	// Registry is the durable lease seam (lease.Store).
	Registry leaseapi.LeaseRegistry
	// TokenReviews authenticates the SA-token path.
	TokenReviews TokenReviewClient
	// Tenancy derives session attribution; nil fails closed (see type).
	Tenancy TenancySource
	// StudioSAs is the studio identity-class allowlist; empty takes
	// DefaultStudioSAs (the sa/studio principal).
	StudioSAs []string
	// Now overrides the clock (tests).
	Now func() time.Time
}

// Service implements the exchange. Safe for concurrent use.
type Service struct {
	cfg Config
}

// New builds the exchange service; every dependency but Tenancy is
// required (its absence is the documented fail-closed posture, not a
// construction error).
func New(cfg Config) (*Service, error) {
	if len(cfg.Signers) == 0 {
		return nil, errors.New("exchange: no signers")
	}
	if cfg.Registry == nil {
		return nil, errors.New("exchange: no lease registry")
	}
	if cfg.TokenReviews == nil {
		return nil, errors.New("exchange: no token review client")
	}
	if len(cfg.StudioSAs) == 0 {
		cfg.StudioSAs = DefaultStudioSAs
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{cfg: cfg}, nil
}

// Exchange validates the presented credential and, on success, mints a
// session-lease-scoped token (≤15 min — the same mint
// path as the 9443 refresh). The optional origin carries studio
// judge/run attribution (§5.5): nil records nothing.
func (s *Service) Exchange(ctx context.Context, credential string, audiences []string, origin *Origin) (*Result, error) {
	if strings.TrimSpace(credential) == "" {
		return nil, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "credential is required"}
	}
	granted, studio, err := classifyRequest(audiences, origin)
	if err != nil {
		return nil, err
	}
	if !looksLikeJWT(credential) {
		// Core service-principal credential: the fail-closed
		// stub with its own error — never conflated with an SA-token
		// rejection.
		return nil, &Error{
			Status: http.StatusNotImplemented,
			Slug:   "core-credential-unsupported",
			Title:  "Credential type unsupported",
			Detail: "core service-principal credentials are not verifiable yet (pending the core verification contract)",
		}
	}
	rev, err := s.cfg.TokenReviews.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     credential,
			Audiences: []string{saTokenAudience},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		// A TokenReview API failure is not an authentication verdict.
		return nil, &Error{Status: http.StatusServiceUnavailable, Slug: "token-review-unavailable", Title: "Token review unavailable", Detail: "TokenReview is unavailable"}
	}
	if !rev.Status.Authenticated || rev.Status.User.Username == "" {
		return nil, &Error{Status: http.StatusUnauthorized, Slug: "lease-invalid", Title: "Lease invalid", Detail: "credential not authenticated for the gateway audience"}
	}
	principal := rev.Status.User.Username
	ref, ok := sessionRef(principal)
	if !ok {
		return nil, &Error{Status: http.StatusUnauthorized, Slug: "lease-invalid", Title: "Lease invalid", Detail: "only service-account principals hold session leases"}
	}
	if len(granted) == 0 {
		// No policy document configures a session default — the request
		// must name its grant (and a token with no audiences verifies
		// against nothing).
		return nil, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "audiences are required for a session lease"}
	}
	inStudioClass := studioPrincipal(principal, s.cfg.StudioSAs)
	// Scoped issuance (§5.5): a caller mints audiences appropriate to
	// its identity class — the studio class exactly the two studio
	// shapes, every other principal exactly the surface enum.
	if studio && !inStudioClass {
		return nil, &Error{Status: http.StatusForbidden, Slug: "audience-not-mintable", Title: "Audience not mintable", Detail: "studio lease audiences require the studio identity class"}
	}
	if !studio && inStudioClass {
		return nil, &Error{Status: http.StatusForbidden, Slug: "audience-not-mintable", Title: "Audience not mintable", Detail: "the studio identity class mints exactly the studio lease audiences"}
	}
	if origin != nil && !inStudioClass {
		return nil, &Error{Status: http.StatusForbidden, Slug: "origin-not-allowed", Title: "Origin not allowed", Detail: "origin attribution is a studio-class grant"}
	}
	var ws, pj string
	if studio {
		ws, pj, err = s.studioAttribution(ctx, principal, granted)
	} else {
		ws, pj, err = s.tenancyAttribution(ctx, principal)
	}
	if err != nil {
		return nil, err
	}
	runID, graderID, generation := leaseGeneration(granted, origin)
	leaseID, err := s.cfg.Registry.EnsureLease(ctx, ref, generation, ws, strPtr(pj))
	if err != nil {
		return nil, &Error{Status: http.StatusServiceUnavailable, Slug: "lease-registry-unavailable", Title: "Lease registry unavailable", Detail: "durable lease registry unavailable"}
	}
	var aud []string
	if studio {
		// Studio lease audiences are minted verbatim (§5.5: aud =
		// wp:sbx:{runId} / wp:studio:{workspace}) — no surface prefix.
		aud = granted
	} else {
		aud = leaseapi.AudienceClaims(granted)
	}
	now := s.cfg.Now().UTC()
	token, err := s.cfg.Signers[0].Mint(lease.Claims{
		LeaseID:       leaseID,
		Aud:           aud,
		ReleaseRef:    ref,
		ReleaseDigest: generation,
		WorkspaceID:   ws,
		ProjectID:     pj,
		RunID:         runID,
		GraderID:      graderID,
	}, now)
	if err != nil {
		return nil, &Error{Status: http.StatusInternalServerError, Slug: "exchange-failed", Title: "Exchange failed", Detail: "token mint failed"}
	}
	if err := s.cfg.Registry.BindToken(ctx, leaseID, lease.TokenHash(token), strings.Join(granted, ","), nil); err != nil {
		return nil, &Error{Status: http.StatusServiceUnavailable, Slug: "lease-registry-unavailable", Title: "Lease registry unavailable", Detail: "lease bind failed"}
	}
	return &Result{Token: token, ExpiresAt: now.Add(lease.TokenTTL), Audiences: granted}, nil
}

// AuthenticateStudio validates a bound studio-class SA credential for
// surfaces that authenticate by credential-in-body rather than a lease
// token (§5.5: the per-run budget register). The credential is the
// authn — TokenReview for the gateway audience — then the studio
// identity-class check, mirroring Exchange's distinct per-credential-kind
// problems: a non-JWT credential is the fail-closed
// core-credential-unsupported stub, an SA that fails TokenReview is
// lease-invalid, and an authenticated SA outside the studio class is
// studio-class-required.
func (s *Service) AuthenticateStudio(ctx context.Context, credential string) (string, *Error) {
	if strings.TrimSpace(credential) == "" {
		return "", &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "credential is required"}
	}
	if !looksLikeJWT(credential) {
		return "", &Error{
			Status: http.StatusNotImplemented,
			Slug:   "core-credential-unsupported",
			Title:  "Credential type unsupported",
			Detail: "core service-principal credentials are not verifiable yet (pending the core verification contract)",
		}
	}
	rev, err := s.cfg.TokenReviews.Create(ctx, &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     credential,
			Audiences: []string{saTokenAudience},
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return "", &Error{Status: http.StatusServiceUnavailable, Slug: "token-review-unavailable", Title: "Token review unavailable", Detail: "TokenReview is unavailable"}
	}
	if !rev.Status.Authenticated || rev.Status.User.Username == "" {
		return "", &Error{Status: http.StatusUnauthorized, Slug: "lease-invalid", Title: "Lease invalid", Detail: "credential not authenticated for the gateway audience"}
	}
	principal := rev.Status.User.Username
	if _, ok := sessionRef(principal); !ok {
		return "", &Error{Status: http.StatusUnauthorized, Slug: "lease-invalid", Title: "Lease invalid", Detail: "only service-account principals hold studio credentials"}
	}
	if !studioPrincipal(principal, s.cfg.StudioSAs) {
		return "", &Error{Status: http.StatusForbidden, Slug: "studio-class-required", Title: "Studio class required", Detail: "budget registration requires the studio identity class"}
	}
	return principal, nil
}

// classifyRequest shape-validates the audience set and the optional
// origin (pre-authn — a malformed request never costs a TokenReview),
// returning the deduped grant set and whether it is a studio-class
// mint. Both classes in one request are refused: a token is either a
// studio lease or a surface lease, never a blend.
func classifyRequest(audiences []string, origin *Origin) (granted []string, studio bool, err error) {
	seenSurface, seenStudio := false, false
	for _, a := range audiences {
		kind, _ := classifyAudience(a)
		switch kind {
		case audienceInvalid:
			return nil, false, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "unknown audience " + a}
		case audienceSurface:
			seenSurface = true
		case audienceStudio:
			seenStudio = true
		}
	}
	if seenSurface && seenStudio {
		return nil, false, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "audiences must be a single grant class"}
	}
	studio = seenStudio
	if origin != nil {
		if origin.RunID == "" {
			return nil, false, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "origin.runId is required when origin is present"}
		}
		if !validOriginToken(origin.RunID) {
			return nil, false, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "origin.runId is not a valid run id"}
		}
		if origin.GraderID != "" && !validOriginToken(origin.GraderID) {
			return nil, false, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "origin.graderId is not a valid grader id"}
		}
		if runID, ok := studioRunAudience(audiences); ok {
			if runID != origin.RunID {
				return nil, false, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "origin.runId does not match the requested run audience"}
			}
			if origin.GraderID != "" {
				// graderId is judge-lease attribution; a run lease is the
				// candidate's own grant and must not share the judge's
				// lease generation.
				return nil, false, &Error{Status: http.StatusBadRequest, Slug: "bad-request", Title: "Bad request", Detail: "origin.graderId applies to the judge lease, not the run lease"}
			}
		}
	}
	return dedup(audiences), studio, nil
}

// studioRunAudience returns the runId of the requested wp:sbx audience,
// if any.
func studioRunAudience(audiences []string) (string, bool) {
	for _, a := range audiences {
		if kind, _ := classifyAudience(a); kind == audienceStudio && strings.HasPrefix(a, studioRunPrefix) {
			return studioRunID(a), true
		}
	}
	return "", false
}

// studioWorkspaceAudience returns the workspace UUID of the requested
// wp:studio audience, if any.
func studioWorkspaceAudience(audiences []string) (string, bool) {
	for _, a := range audiences {
		if kind, _ := classifyAudience(a); kind == audienceStudio && strings.HasPrefix(a, studioWorkspacePrefix) {
			return studioWorkspace(a), true
		}
	}
	return "", false
}

// studioAttribution resolves the studio lease's workspace: the
// wp:studio audience when present (the judge lease is self-contained —
// the studio identity class is the trust anchor that derives it from
// the run's workspace), otherwise the tenancy source. No source, no
// mint: the lease row's workspace_id is NOT NULL and never declared.
func (s *Service) studioAttribution(ctx context.Context, principal string, granted []string) (string, string, error) {
	if ws, ok := studioWorkspaceAudience(granted); ok {
		return ws, "", nil
	}
	return s.tenancyAttribution(ctx, principal)
}

func (s *Service) tenancyAttribution(ctx context.Context, principal string) (string, string, error) {
	if s.cfg.Tenancy == nil {
		return "", "", &Error{
			Status: http.StatusServiceUnavailable,
			Slug:   "attribution-unavailable",
			Title:  "Attribution unavailable",
			Detail: "session-lease attribution has no derived source yet",
		}
	}
	ws, pj, err := s.cfg.Tenancy.SessionTenant(ctx, principal)
	if err != nil || ws == "" {
		return "", "", &Error{Status: http.StatusServiceUnavailable, Slug: "attribution-unavailable", Title: "Attribution unavailable", Detail: "session-lease attribution unavailable"}
	}
	return ws, pj, nil
}

// leaseGeneration resolves the origin attribution and the lease
// generation it implies. The runId comes from the wp:sbx audience (run
// lease) or the origin (judge lease). The generation rides the lease
// row's digest slot so a per-run (and per-grader) mint is a distinct
// lease generation under the (release_ref, release_digest) identity —
// the run lease and the judge lease of one run must not collapse into
// one token slot.
func leaseGeneration(granted []string, origin *Origin) (runID, graderID, generation string) {
	audRunID, isRunLease := studioRunAudience(granted)
	if isRunLease {
		// Run lease: the candidate's own grant — never grader-scoped.
		return audRunID, "", "run:" + audRunID
	}
	if origin == nil {
		return "", "", ""
	}
	runID = origin.RunID
	graderID = origin.GraderID
	generation = "run:" + runID
	if graderID != "" {
		generation += "/grader:" + graderID
	}
	return runID, graderID, generation
}

// sessionRef renders the principal into the lease's release_ref slot:
// "sa/<ns>/<name>" — three segments so the resolver's ref parse holds,
// with the leading "sa" marking a session-attributed (not
// release-pinned) lease in metering. SA usernames are
// "system:serviceaccount:<namespace>:<name>".
func sessionRef(principal string) (string, bool) {
	rest, ok := strings.CutPrefix(principal, saPrincipalPrefix)
	if !ok {
		return "", false
	}
	ns, name, ok := strings.Cut(rest, ":")
	if !ok || ns == "" || name == "" || strings.Contains(name, ":") {
		return "", false
	}
	return "sa/" + ns + "/" + name, true
}

// looksLikeJWT classifies the credential by shape. A core credential
// that happened to be JWT-shaped would fall to the SA path and fail
// TokenReview there — a denial, never a mis-mint.
func looksLikeJWT(credential string) bool {
	parts := strings.Split(credential, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
	}
	return true
}

func dedup(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
