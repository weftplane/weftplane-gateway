// The per-run budget register surface (§5.5, OQ-studio-04): studio-api
// registers the clamped per-run caps at provision so the judge lease
// draws from the same run's budget. The credential is the authn —
// never a bearer lease token — so the route sits outside requireLease
// and mirrors the exchange endpoint's posture (per-source rate limit;
// each live attempt costs a TokenReview call).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/exchange"
)

// StudioAuthenticator validates a bound studio-class SA credential
// (§5.5). Implemented by internal/exchange when lease keys are wired;
// nil keeps the not-implemented stub. The error is the exchange
// package's problem-typed Error, mapped onto the problem+json shape.
type StudioAuthenticator interface {
	AuthenticateStudio(ctx context.Context, credential string) (principal string, err *exchange.Error)
}

// handleBudgetRegister implements POST /v1/budgets/register:
// {"credential", "runId", "tokenCap", "costCapMicros"} — the studio
// identity class registers the run's applied caps. The deployment
// ceiling (§4.4) is the single clamp authority: the response carries
// the applied (post-clamp) caps, and the same values re-register
// idempotently (200 replay). A closed run refuses (409) — after
// teardown nothing reopens a run's spend.
func (s *Server) handleBudgetRegister(w http.ResponseWriter, r *http.Request) {
	if s.cfg.StudioAuth == nil {
		writeProblem(w, http.StatusNotImplemented, "not-implemented", "Not implemented", "budget registration lands when lease keys are configured")
		return
	}
	if s.cfg.Runs == nil {
		writeProblem(w, http.StatusServiceUnavailable, "budget-registry-unavailable", "Budget registry unavailable", "no per-run budget registry is wired")
		return
	}
	if !s.xlimiter.Allow(sourceHost(r.RemoteAddr), time.Now()) {
		w.Header().Set("Retry-After", "60")
		writeProblem(w, http.StatusTooManyRequests, "rate-limited", "Rate limited", "too many register attempts from this source")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
	if err != nil {
		writeProblem(w, http.StatusRequestEntityTooLarge, "bad-request", "Bad request", "body exceeds the configured limit")
		return
	}
	var req struct {
		Credential    string `json:"credential"`
		RunID         string `json:"runId"`
		TokenCap      int64  `json:"tokenCap"`
		CostCapMicros int64  `json:"costCapMicros"`
	}
	if json.Unmarshal(body, &req) != nil || req.Credential == "" || req.RunID == "" {
		writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "credential and runId are required")
		return
	}
	// §5.5: caps are never negative, and the runId must satisfy the exact
	// studio run-audience grammar (it keys the registry and the judge
	// lease's wp:sbx audience — attribution strings are never free-form).
	if req.TokenCap < 0 || req.CostCapMicros < 0 {
		writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "tokenCap and costCapMicros must not be negative")
		return
	}
	if exchange.StudioAudienceClass("wp:sbx:"+req.RunID) != exchange.StudioClassRun {
		writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "runId is not a valid run id")
		return
	}
	if _, err := s.cfg.StudioAuth.AuthenticateStudio(r.Context(), req.Credential); err != nil {
		var xe *exchange.Error
		if errors.As(err, &xe) {
			writeProblem(w, xe.Status, xe.Slug, xe.Title, xe.Detail)
			return
		}
		writeProblem(w, http.StatusInternalServerError, "register-failed", "Register failed", "credential validation failed")
		return
	}
	tokenCap := minPositive(req.TokenCap, s.cfg.BudgetCeilingTokens)
	costCap := minPositive(req.CostCapMicros, s.cfg.BudgetCeilingCostMicros)
	if tokenCap <= 0 {
		// A run budget is never absent and never unlimited (§5.4/§5.5):
		// the token cap is the enforceable floor of the registry.
		writeProblem(w, http.StatusBadRequest, "budget-absent", "Budget absent", "the applied budget has no token cap (budgets are never unlimited)")
		return
	}
	if err := s.cfg.Runs.RegisterRun(req.RunID, tokenCap, costCap); err != nil {
		if errors.Is(err, budget.ErrRunClosed) {
			writeProblem(w, http.StatusConflict, "budget-closed", "Run budget closed", "the run's budget is closed; registration refused")
			return
		}
		writeProblem(w, http.StatusInternalServerError, "register-failed", "Register failed", "budget registration failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"runId":         req.RunID,
		"tokenCap":      tokenCap,
		"costCapMicros": costCap,
	})
}

// minPositive applies the §4.4 clamp per dimension: the effective cap is
// the min of the proposal and the ceiling over the positive values (an
// absent side defers to the other; both absent leaves zero — refused
// upstream as a budget that is never unlimited).
func minPositive(a, b int64) int64 {
	switch {
	case a <= 0:
		if b < 0 {
			return 0
		}
		return b
	case b <= 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}
