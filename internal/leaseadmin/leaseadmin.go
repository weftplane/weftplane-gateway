// Package leaseadmin is the 9443 admin surface for Core-mediated
// teardown (§5.5, OQ-studio-04): the TeardownComplete finalizer issues
// the lease-revocation event and Core acts on it — revoking the run's
// leases (belt and braces; the ≤15-min TTL would self-immolate anyway)
// and closing the run's budget. Both operations are idempotent and
// POST-shaped, authenticated by the mTLS peer allowlist (the Core
// service principal, §7.1) — no peer, no allowlist match, no action.
package leaseadmin

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/leaseapi"
)

// problemTypePrefix is the gateway's problem-type namespace (§5.1).
const problemTypePrefix = "https://weftplane.io/problems/"

// DefaultAllowedSAs is the admin caller allowlist: the Core service
// principal (§7.1 — sa/core is the sanctioned 9443 teardown actor).
// WFP_ADMIN_ALLOWED_SAS overrides (same convention as the refresh
// allowlist: "sa/<name>" any-namespace, "ns/<ns>/sa/<name>" pinned).
var DefaultAllowedSAs = []string{"sa/core"}

// LeaseRevoker is the durable revoke seam (implemented by lease.Store).
type LeaseRevoker interface {
	RevokeByID(ctx context.Context, leaseID string) (int64, error)
	RevokeByAudience(ctx context.Context, audience string) (int64, error)
}

// Config wires the admin surface.
type Config struct {
	// Revoker is the lease registry; nil denies everything.
	Revoker LeaseRevoker
	// Runs is the per-run budget registry; nil disables budget close
	// (the endpoint reports 503, never a fake success).
	Runs *budget.RunBudgets
	// AllowedSAs is the mTLS peer allowlist; empty = DefaultAllowedSAs.
	AllowedSAs []string
	// Log receives one line per action; nil stays silent.
	Log *slog.Logger
}

// Admin serves the teardown endpoints. Safe for concurrent use.
type Admin struct {
	cfg Config
}

// New validates the minimum wiring. A nil Revoker is a construction
// error: an admin surface that cannot act must fail startup, not
// serve 200s.
func New(cfg Config) (*Admin, error) {
	if cfg.Revoker == nil {
		return nil, errors.New("leaseadmin: no lease revoker")
	}
	if len(cfg.AllowedSAs) == 0 {
		cfg.AllowedSAs = DefaultAllowedSAs
	}
	return &Admin{cfg: cfg}, nil
}

func (a *Admin) allowed(r *http.Request) bool {
	return leaseapi.PeerAllowed(a.cfg.AllowedSAs, leaseapi.PeerIDs(r))
}

// HandleRevoke implements POST /v1/leases/revoke: {"leaseId"} or
// {"audience"} (at least one; both revokes their union).
// Idempotent — zero rows is a 200 with revoked: 0.
func (a *Admin) HandleRevoke() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.allowed(r) {
			writeProblem(w, http.StatusForbidden, "peer-not-allowed", "Peer not allowed", "revocation requires an allowlisted mTLS peer")
			return
		}
		var req struct {
			LeaseID  string `json:"leaseId"`
			Audience string `json:"audience"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || (req.LeaseID == "" && req.Audience == "") {
			writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "leaseId or audience is required")
			return
		}
		var total int64
		ctx := r.Context()
		if req.LeaseID != "" {
			n, err := a.cfg.Revoker.RevokeByID(ctx, req.LeaseID)
			if err != nil {
				writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "leaseId is not a valid lease id")
				return
			}
			total += n
		}
		if req.Audience != "" {
			n, err := a.cfg.Revoker.RevokeByAudience(ctx, req.Audience)
			if err != nil {
				writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "audience is not a valid revoke target")
				return
			}
			total += n
		}
		if a.cfg.Log != nil && total > 0 {
			a.cfg.Log.Info("leases revoked (teardown)", "rows", total, "leaseId", req.LeaseID != "", "audience", req.Audience != "")
		}
		writeJSON(w, map[string]any{"revoked": total})
	}
}

// HandleBudgetClose implements POST /v1/budgets/close: {"runId"} — the
// "budget closed" step of the teardown sequence. Idempotent; an
// unknown run closes as nothing (no registry entry to flip), reported
// honestly in the response.
func (a *Admin) HandleBudgetClose() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.allowed(r) {
			writeProblem(w, http.StatusForbidden, "peer-not-allowed", "Peer not allowed", "budget close requires an allowlisted mTLS peer")
			return
		}
		if a.cfg.Runs == nil {
			writeProblem(w, http.StatusServiceUnavailable, "budget-registry-unavailable", "Budget registry unavailable", "no per-run budget registry is wired")
			return
		}
		var req struct {
			RunID string `json:"runId"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.RunID == "" {
			writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "runId is required")
			return
		}
		known := a.cfg.Runs.Close(req.RunID)
		if a.cfg.Log != nil {
			a.cfg.Log.Info("run budget closed (teardown)", "runId", req.RunID, "known", known)
		}
		writeJSON(w, map[string]any{"closed": true, "known": known})
	}
}

func writeProblem(w http.ResponseWriter, status int, slug, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   problemTypePrefix + slug,
		"title":  title,
		"status": status,
		"detail": detail,
	})
}

func writeJSON(w http.ResponseWriter, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}
