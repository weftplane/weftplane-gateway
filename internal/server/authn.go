// Authn endpoints on the 8443 surface (§5.8): JWKS publication,
// credential exchange, and lease introspection. All three are live only
// when lease keys are configured — nil keeps the not-implemented stub,
// so a no-key deployment keeps its deny-by-default posture.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/exchange"
)

// Exchanger implements the §5.8.5 credential exchange. Implemented by
// internal/exchange when the keyset is wired. Origin is the optional
// studio judge/run attribution (§5.5, OQ-studio-04) — nil when absent.
type Exchanger interface {
	Exchange(ctx context.Context, credential string, audiences []string, origin *exchange.Origin) (*exchange.Result, error)
}

// handleJWKS serves the gateway's public signing keys (§5.8: published
// internally, 90-day dual-key overlap). The set is precomputed at
// startup — key rotation is a secret swap plus roll, matching the
// chart's file-based delivery.
func (s *Server) handleJWKS(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.JWKS == nil {
		writeProblem(w, http.StatusNotImplemented, "not-implemented", "Not implemented", "JWKS publishes when lease keys are configured")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	// No intermediation: a stale cached keyset outlives a rotation
	// (the 90-day overlap is defense-in-depth, not the fix).
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.cfg.JWKS)
}

// handleExchange implements POST /v1/token/exchange: the presented
// credential is the authn — never a bearer lease token — so this
// endpoint sits OUTSIDE requireLease. It is per-source rate-limited:
// unauthenticated + one TokenReview call per attempt = amplification.
// Exchanger errors are problem-typed; the distinct per-credential-kind
// errors are the exchange package's contract.
func (s *Server) handleExchange(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Exchanger == nil {
		writeProblem(w, http.StatusNotImplemented, "not-implemented", "Not implemented", "token exchange lands when lease keys are configured")
		return
	}
	if !s.xlimiter.Allow(sourceHost(r.RemoteAddr), time.Now()) {
		w.Header().Set("Retry-After", "60")
		writeProblem(w, http.StatusTooManyRequests, "rate-limited", "Rate limited", "too many exchange attempts from this source")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes))
	if err != nil {
		writeProblem(w, http.StatusRequestEntityTooLarge, "bad-request", "Bad request", "body exceeds the configured limit")
		return
	}
	var req struct {
		Credential string   `json:"credential"`
		Audiences  []string `json:"audiences"`
		Origin     *struct {
			RunID    string `json:"runId"`
			GraderID string `json:"graderId"`
		} `json:"origin"`
	}
	if json.Unmarshal(body, &req) != nil || req.Credential == "" {
		writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", "credential is required")
		return
	}
	var origin *exchange.Origin
	if req.Origin != nil {
		origin = &exchange.Origin{RunID: req.Origin.RunID, GraderID: req.Origin.GraderID}
	}
	res, err := s.cfg.Exchanger.Exchange(r.Context(), req.Credential, req.Audiences, origin)
	if err != nil {
		var xe *exchange.Error
		if errors.As(err, &xe) {
			writeProblem(w, xe.Status, xe.Slug, xe.Title, xe.Detail)
			return
		}
		writeProblem(w, http.StatusInternalServerError, "exchange-failed", "Exchange failed", "credential exchange failed")
		return
	}
	writeJSON(w, http.StatusOK, exchangeResult{
		Token:     res.Token,
		ExpiresAt: res.ExpiresAt.UTC().Format(time.RFC3339),
		Audiences: nonNil(res.Audiences),
	})
}

// handleLeasesSelf implements GET /v1/leases/self (§5.1): the caller's
// own lease snapshot — the token's grant set and expiry. The §5.4
// budget snapshot (committed/reserved/limit) needs a router-internal
// seam the resolver does not expose; it is omitted in-wave (optional
// per the contract) while the scopes still enforce on the data path.
func (s *Server) handleLeasesSelf(w http.ResponseWriter, _ *http.Request, l *Lease) {
	writeJSON(w, http.StatusOK, map[string]any{
		"leaseId":   l.LeaseID,
		"audiences": nonNil(l.Audiences),
		"expiresAt": l.ExpiresAt.UTC().Format(time.RFC3339),
	})
}

type exchangeResult struct {
	Token     string   `json:"token"`
	ExpiresAt string   `json:"expiresAt"`
	Audiences []string `json:"audiences"`
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// nonNil keeps optional arrays contract-shaped (an explicit empty array,
// never null).
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
