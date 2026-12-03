package leaseapi

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/weftplane/weftplane-gateway/internal/lease"
	leasev1 "github.com/weftplane/weftplane-gateway/internal/leasev1"
	leasev1connect "github.com/weftplane/weftplane-gateway/internal/leasev1/leasev1connect"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/releases"
)

// DefaultAllowedSAs is the 9443 caller allowlist (§5.8): the operator's
// agentrelease-controller is the only sanctioned refresher. WFP_INTERNAL_ALLOWED_SAS
// overrides (comma-separated, ns/<ns>/sa/<name> or sa/<name>).
var DefaultAllowedSAs = []string{"sa/operator"}

// MetadataSource supplies lease attribution (§4.1 gateway.leases has a
// NOT NULL workspace_id). Attribution is derived, never declared:
// the compiled policy document is the source, so an
// erroring source or an absent workspace denies every refresh
// (fail-closed). PolicyMetadata is the document-backed implementation.
type MetadataSource interface {
	LeaseMetadata(ctx context.Context, releaseRef, releaseDigest string) (workspaceID, projectID string, err error)
}

// LeaseRegistry is the durable lease seam (implemented by lease.Store,
// §4.1): find-or-create plus credential rebind. An interface keeps the
// deny-by-default posture explicit in tests (nil = no durable lease).
type LeaseRegistry interface {
	EnsureLease(ctx context.Context, releaseRef, digest, workspaceID string, projectID *string) (string, error)
	BindToken(ctx context.Context, leaseID string, tokenHash []byte, audience string, expiresAt *time.Time) error
}

// Config wires the Refresh service. Every dependency is optional at
// construction and each absence fails closed with a distinct problem.
type Config struct {
	// Signers: [0] mints; all verify (§5.8 dual-key overlap).
	Signers []*lease.Signer
	// Releases is the CR-observed digest view; nil denies all.
	Releases releases.Source
	// Policy is the compiled-document cache (the lease's backing
	// policy must be live); nil denies all.
	Policy *policy.Cache
	// Leases persists the registry; nil denies all (no durable lease).
	Leases LeaseRegistry
	// Metadata resolves workspace/project attribution; nil denies all.
	Metadata MetadataSource
	// AllowedSAs is the 9443 caller allowlist; empty = DefaultAllowedSAs.
	AllowedSAs []string
	// Log receives one warn per refused metadata resolution (identity
	// strings only); nil stays silent.
	Log *slog.Logger
	// Now is the injectable clock (§8.3 controllable-clock tests).
	Now func() time.Time
}

// Service implements the generated LeaseServiceHandler.
type Service struct {
	cfg Config
}

// NewService validates the minimum wiring.
func NewService(cfg Config) (*Service, error) {
	if len(cfg.Signers) == 0 {
		return nil, errors.New("leasev1: no signing keys (WFP_LEASE_KEY_CURRENT)")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if len(cfg.AllowedSAs) == 0 {
		cfg.AllowedSAs = DefaultAllowedSAs
	}
	return &Service{cfg: cfg}, nil
}

// Mount returns the procedure pattern and the peer-stashing handler.
func (s *Service) Mount() (string, http.Handler) {
	pattern, h := leasev1connect.NewLeaseServiceHandler(s)
	return pattern, withPeerID(h)
}

var validAudiences = map[string]bool{"model": true, "mcp": true, "a2a": true}

// ValidAudience reports whether the name is a grantable lease audience
// (the openapi enum: model | mcp | a2a).
func ValidAudience(a string) bool { return validAudiences[a] }

// AudienceClaims renders the granted set as token aud values.
func AudienceClaims(granted []string) []string { return audClaims(granted) }

// Refresh mints a fresh lease-scoped token (§5.8): verify the mTLS peer,
// verify the digest against the CR-observed pin, require live
// policy, resolve attribution, lazily create the lease, mint,
// rebind the credential.
func (s *Service) Refresh(ctx context.Context, req *connect.Request[leasev1.RefreshRequest]) (*connect.Response[leasev1.RefreshResponse], error) {
	if !peerAllowed(s.cfg.AllowedSAs, peerIDs(ctx)) {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("peer not allowlisted"))
	}
	ref := req.Msg.GetReleaseRef()
	digest := req.Msg.GetReleaseDigest()
	if err := validRef(ref); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if err := validDigest(digest); err != nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, err)
	}
	if s.cfg.Releases == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("release source unavailable"))
	}
	observed, live := s.cfg.Releases.DigestFor(ref)
	if !live {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("release not observed live"))
	}
	if observed != digest {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("release digest does not match the CR-observed pin"))
	}
	if s.cfg.Policy == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("policy unavailable"))
	}
	doc, err := s.cfg.Policy.Get(ctx, digest)
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("policy unavailable"))
	}
	granted, err := grantAudiences(req.Msg.GetAudiences(), doc.LeaseAudiences)
	if err != nil {
		return nil, connect.NewError(connect.CodePermissionDenied, err)
	}
	if s.cfg.Metadata == nil {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("lease metadata unavailable"))
	}
	ws, pj, err := s.cfg.Metadata.LeaseMetadata(ctx, ref, digest)
	if err != nil || ws == "" {
		// The problem code above collapses every cause; this is the only
		// place the reason survives. Identity strings only — attribution
		// values never reach the log.
		if s.cfg.Log != nil {
			if err != nil {
				s.cfg.Log.Warn("lease metadata unavailable", "releaseRef", ref, "releaseDigest", digest, "err", err)
			} else {
				s.cfg.Log.Warn("lease metadata unavailable", "releaseRef", ref, "releaseDigest", digest, "reason", "empty workspace attribution")
			}
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("lease metadata unavailable"))
	}
	if s.cfg.Leases == nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("lease store unavailable"))
	}
	leaseID, err := s.cfg.Leases.EnsureLease(ctx, ref, digest, ws, strPtr(pj))
	if err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("lease store unavailable"))
	}
	now := s.cfg.Now().UTC()
	token, err := s.cfg.Signers[0].Mint(lease.Claims{
		LeaseID:       leaseID,
		Aud:           audClaims(granted),
		ReleaseRef:    ref,
		ReleaseDigest: digest,
		WorkspaceID:   ws,
		ProjectID:     pj,
	}, now)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("mint failed"))
	}
	if err := s.cfg.Leases.BindToken(ctx, leaseID, lease.TokenHash(token), strings.Join(granted, ","), nil); err != nil {
		return nil, connect.NewError(connect.CodeUnavailable, errors.New("lease store unavailable"))
	}
	return connect.NewResponse(&leasev1.RefreshResponse{
		LeaseId:   leaseID,
		Token:     token,
		ExpiresAt: timestamppb.New(now.Add(lease.TokenTTL)),
		Audiences: granted,
	}), nil
}

// grantAudiences resolves the request's audience set against the
// policy-configured one (§5.8: empty request = the lease's configured
// set). A requested set not fully configured is refused, not silently
// intersected — minting beyond the compiled policy is a privilege
// grant. The configured set is itself filtered to the valid names: an
// out-of-band entry in the compiled document must not mint verbatim.
func grantAudiences(requested, configured []string) ([]string, error) {
	for _, a := range requested {
		if !validAudiences[a] {
			return nil, errors.New("unknown audience " + a)
		}
	}
	var valid []string
	cfgSet := map[string]bool{}
	for _, a := range configured {
		if validAudiences[a] && !cfgSet[a] {
			cfgSet[a] = true
			valid = append(valid, a)
		}
	}
	if len(cfgSet) == 0 {
		return nil, errors.New("policy configures no lease audiences")
	}
	if len(requested) == 0 {
		return valid, nil
	}
	for _, a := range requested {
		if !cfgSet[a] {
			return nil, errors.New("audience not configured: " + a)
		}
	}
	return requested, nil
}

func audClaims(granted []string) []string {
	out := make([]string, 0, len(granted))
	for _, a := range granted {
		out = append(out, lease.AudiencePrefix+a)
	}
	return out
}

func validRef(ref string) error {
	parts := strings.Split(ref, "/")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return errors.New("release_ref must be {cluster}/{namespace}/{name}")
	}
	return nil
}

func validDigest(d string) error {
	const p = "sha256:"
	if !strings.HasPrefix(d, p) || len(d) != len(p)+64 {
		return errors.New("release_digest must be sha256:<64 hex>")
	}
	for _, c := range d[len(p):] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return errors.New("release_digest must be sha256:<64 hex>")
		}
	}
	return nil
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}
