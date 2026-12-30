package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/a2a"
	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/mcp"
	"github.com/weftplane/weftplane-gateway/internal/router"
)

// newRequestID is a random 16-byte hex id (correlation with request_log;
// the incoming X-Request-Id is honored when present).
func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("req-%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

// problem is the RFC 9457 document (§5.1): gateway problem types carry
// the slug, the request id for correlation, and machine-readable details.
type problem struct {
	Type      string         `json:"type"`
	Title     string         `json:"title"`
	Status    int            `json:"status"`
	Detail    string         `json:"detail,omitempty"`
	RequestID string         `json:"requestId,omitempty"`
	Details   map[string]any `json:"details,omitempty"`
}

func writeProblem(w http.ResponseWriter, status int, slug, title, detail string) {
	writeProblemFull(w, status, slug, title, detail, "", nil)
}

func writeProblemFull(w http.ResponseWriter, status int, slug, title, detail, requestID string, details map[string]any) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problem{
		Type:      ProblemTypePrefix + slug,
		Title:     title,
		Status:    status,
		Detail:    detail,
		RequestID: requestID,
		Details:   details,
	})
}

// routeProblem maps a router error onto its problem response (§5.1 slug
// set; budget denials carry the machine-readable details and the
// Retry-After target, §5.4). The detail is the safe summary from
// problemForRoute — dial failures wrap *url.Error with the upstream URL
// (admin-gated custom BaseURLs included) and must never reach the agent.
func (s *Server) routeProblem(w http.ResponseWriter, _ *http.Request, err error) {
	status, slug, title, detail, details := problemForRoute(err)
	if retry, ok := details["retryAfterSeconds"].(int); ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		delete(details, "retryAfterSeconds")
	}
	if d, ok := details["resetAt"].(string); ok && status == http.StatusTooManyRequests {
		// Retry-After to the next UTC boundary, seconds-resolution.
		if t, terr := time.Parse(time.RFC3339, d); terr == nil {
			if secs := int(time.Until(t).Seconds()) + 1; secs > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(secs))
			}
		}
	}
	writeProblemFull(w, status, slug, title, detail, requestIDOf(w), details)
}

// problemForRoute classifies a router error and returns its sanitized
// detail (mcpProblem's rule: safe summaries only). The bad-request
// default is the one exception — its errors are our own parse
// diagnostics against the caller's body, not upstream material.
func problemForRoute(err error) (status int, slug, title, detail string, details map[string]any) {
	var denial budget.Denial
	switch {
	case errors.Is(err, router.ErrPolicyUnavailable):
		return http.StatusTooManyRequests, "policy-unavailable", "Policy unavailable", "the policy engine is unavailable", map[string]any{"retryAfterSeconds": 10}
	case errors.As(err, &denial):
		return http.StatusTooManyRequests, "budget-exceeded", "Budget exceeded", "the request would exceed a budget scope", denialDetails(denial)
	case errors.Is(err, router.ErrBudgetCostExceeded):
		return http.StatusPaymentRequired, "cost-exceeded", "Cost budget exceeded", "the request would exceed a cost budget", nil
	case errors.Is(err, router.ErrBudgetUnavailable):
		return http.StatusTooManyRequests, "budget-unavailable", "Budget unavailable", "the budget engine is unavailable", map[string]any{"retryAfterSeconds": 5}
	case errors.Is(err, router.ErrRateLimited):
		return http.StatusTooManyRequests, "rate-limited", "Rate limited", "too many concurrent requests", nil
	case errors.Is(err, router.ErrModelNotAllowed), errors.Is(err, router.ErrNoCandidates):
		return http.StatusForbidden, "model-not-allowed", "Model not allowed", "no policy candidate is allowed for this request", nil
	case errors.Is(err, router.ErrKeyUnavailable):
		return http.StatusServiceUnavailable, "provider-unavailable", "Provider unavailable", "the provider credential is unavailable", nil
	case errors.Is(err, router.ErrProviderUnavailable):
		return http.StatusBadGateway, "provider-unavailable", "Provider unavailable", "the provider could not be reached", nil
	default:
		return http.StatusBadRequest, "bad-request", "Bad request", err.Error(), nil
	}
}

// denialDetails renders the §5.4 exceeded semantics: scope, window,
// limit, committed, reserved, resetAt.
func denialDetails(d budget.Denial) map[string]any {
	return map[string]any{
		"scope":     d.Scope,
		"window":    string(d.Window),
		"limit":     d.Limit,
		"committed": d.Committed,
		"reserved":  d.Reserved,
		"resetAt":   d.ResetAt.UTC().Format(time.RFC3339),
	}
}

func (s *Server) mcpProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mcp.ErrDenied):
		writeProblem(w, http.StatusForbidden, "mcp-not-allowed", "MCP server not allowlisted", err.Error())
	case errors.Is(err, mcp.ErrToolDenied):
		writeProblem(w, http.StatusForbidden, "tool-not-allowed", "Tool not allowlisted", err.Error())
	case errors.Is(err, mcp.ErrBadBody):
		writeProblem(w, http.StatusBadRequest, "bad-request", "Bad request", err.Error())
	default: // ErrUpstream, ErrBadTarget — upstream detail never reaches
		// the agent (it carries internal hosts/addresses); correlate by
		// request id server-side.
		writeProblem(w, http.StatusBadGateway, "mcp-unavailable", "MCP upstream unavailable", "the MCP upstream could not be reached")
	}
}

func (s *Server) a2aProblem(w http.ResponseWriter, err error) {
	var denial budget.Denial
	switch {
	case errors.Is(err, a2a.ErrOriginInvalid):
		writeProblem(w, http.StatusUnauthorized, "lease-invalid", "Lease invalid", "the origin lease could not be validated")
	case errors.Is(err, a2a.ErrBudgetExceeded):
		// §5.7: the origin's budget refusal carries the same exceeded
		// semantics as the routing path (details + Retry-After).
		details := map[string]any{}
		if errors.As(err, &denial) {
			details = denialDetails(denial)
		}
		w.Header().Set("Retry-After", "0")
		writeProblemFull(w, http.StatusTooManyRequests, "budget-exceeded", "Budget exceeded", err.Error(), requestIDOf(w), details)
	case errors.Is(err, a2a.ErrBudgetUnavailable):
		w.Header().Set("Retry-After", "5")
		writeProblem(w, http.StatusTooManyRequests, "budget-unavailable", "Budget unavailable", err.Error())
	case errors.Is(err, a2a.ErrPolicyUnavailable):
		w.Header().Set("Retry-After", "5")
		writeProblem(w, http.StatusTooManyRequests, "policy-unavailable", "Policy unavailable", "the origin release policy could not be resolved")
	case errors.Is(err, a2a.ErrOriginUnavailable):
		writeProblem(w, http.StatusServiceUnavailable, "origin-context-unavailable", "Origin context unavailable", "A2A origin context is not configured")
	case errors.Is(err, a2a.ErrPeerDenied):
		writeProblem(w, http.StatusForbidden, "a2a-peer-not-allowed", "A2A peer not allowlisted", err.Error())
	case errors.Is(err, a2a.ErrLoopExceeded):
		writeProblem(w, http.StatusForbidden, "a2a-loop-exceeded", "A2A hop limit exceeded", err.Error())
	default: // ErrBadTarget, ErrUpstream — same sanitization as MCP.
		writeProblem(w, http.StatusBadGateway, "a2a-unreachable", "A2A peer unreachable", "the A2A peer could not be reached")
	}
}

// parseInfer decodes the /v1/infer neutral shape into the IR. The wire
// names are the published contract's (api/openapi.yaml InferRequest):
// camelCase scalars, messages[].content, tools[].inputSchema. Unknown
// keys are rejected — the infer surface is fully interpreted, and a
// silently-dropped field would misrepresent the request to the provider
// (§5.2 fail-closed translation). The one exception is metadata: it is
// contract-sanctioned but uninterpreted in v0.x.
func parseInfer(body []byte) (*adapter.NeutralRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("body is not JSON: %v", err)
	}
	known := map[string]bool{
		"model": true, "system": true, "messages": true, "tools": true,
		"maxTokens": true, "temperature": true, "topP": true, "stop": true,
		"stream": true, "metadata": true,
	}
	for k := range raw {
		if !known[k] {
			return nil, fmt.Errorf("field %q is not part of the infer surface", k)
		}
	}
	var wire struct {
		Model       string        `json:"model"`
		System      string        `json:"system"`
		Messages    []wireMessage `json:"messages"`
		Tools       []wireTool    `json:"tools"`
		MaxTokens   int           `json:"maxTokens"`
		Temperature *float64      `json:"temperature"`
		TopP        *float64      `json:"topP"`
		Stop        []string      `json:"stop"`
		Stream      bool          `json:"stream"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return nil, fmt.Errorf("infer shape invalid: %v", err)
	}
	n := &adapter.NeutralRequest{
		Model:     wire.Model,
		System:    wire.System,
		MaxTokens: wire.MaxTokens,
		Stream:    wire.Stream,
		Stop:      wire.Stop,
	}
	if wire.Temperature != nil {
		t := *wire.Temperature
		n.Temperature = &t
	}
	if wire.TopP != nil {
		p := *wire.TopP
		n.TopP = &p
	}
	for _, m := range wire.Messages {
		n.Messages = append(n.Messages, adapter.Message{Role: adapter.Role(m.Role), Text: m.Content})
	}
	for _, tl := range wire.Tools {
		n.Tools = append(n.Tools, adapter.Tool{Name: tl.Name, Description: tl.Description, InputSchema: tl.InputSchema})
	}
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return n, nil
}

type wireMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type wireTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"inputSchema"`
}
