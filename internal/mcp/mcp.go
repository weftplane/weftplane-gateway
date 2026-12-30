// Package mcp implements the MCP egress proxy (docs/design-gateway.md
// §5.6): servers are resolved through the (workspace, name, digest)
// pin — default deny, mutable channels never re-resolve here — per-tool
// allowlists are enforced on JSON-RPC tool calls, and upstream dials run
// through the SSRF-checked transport (plain http only for in-cluster
// entries compiled into the policy). Payloads are forwarded verbatim:
// the Gateway never interprets MCP payloads beyond the allowlist scan,
// usage metering, and redaction.
package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/vault"
)

// Proxy errors — the server maps them onto RFC 9457 problems (§5.1).
var (
	ErrDenied     = errors.New("mcp: server not allowlisted")        // 403 mcp-not-allowed
	ErrToolDenied = errors.New("mcp: tool not allowlisted")          // 403 tool-not-allowed
	ErrUpstream   = errors.New("mcp: upstream unavailable")          // 502 mcp-unavailable
	ErrBadTarget  = errors.New("mcp: upstream target not permitted") // scheme/SSRF refusal
	ErrBadBody    = errors.New("mcp: malformed request body")        // 400
)

// Request is one proxied MCP call.
type Request struct {
	RequestID   string
	TraceID     string
	WorkspaceID string
	ProjectID   string
	LeaseID     string
	Release     metering.ReleaseRef
	// Target pins the server: the (workspace, name, digest) triple.
	Workspace string
	Name      string
	Digest    string
	// Method/Path/Query/Body forward the client surface verbatim. Method
	// POST with a JSON-RPC body is subject to the per-tool allowlist.
	Method string
	Path   string
	Query  string
	Body   []byte
}

// Deps wire the proxy.
type Deps struct {
	Policies *policy.Cache
	Keys     vault.KeySource
	Meter    *metering.Emitter
	// SSRFClient enforces the SSRF-checked dialer for policy-untrusted
	// (non-in-cluster) targets; plainClient is used only for in-cluster
	// targets whose URL came from the compiled policy.
	SSRFClient  *http.Client
	PlainClient *http.Client
}

// Proxy is the MCP egress proxy. Safe for concurrent use.
type Proxy struct {
	deps Deps
}

// New builds the proxy.
func New(d Deps) *Proxy { return &Proxy{deps: d} }

// Resolve applies the default-deny pin and returns the compiled target.
func (p *Proxy) Resolve(ctx context.Context, r *Request) (*policy.MCPTarget, error) {
	doc, err := p.deps.Policies.Get(ctx, r.Release.Digest)
	if err != nil {
		return nil, fmt.Errorf("%w: policy unavailable", ErrDenied)
	}
	target, ok := doc.MCPAllowed(r.Workspace, r.Name, r.Digest)
	if !ok {
		return nil, ErrDenied
	}
	return &target, nil
}

// Do proxies one call: pin → tool allowlist → verbatim forward → meter.
// The response body is the upstream's, unread (streaming bodies are
// piped by the server); the caller closes it.
func (p *Proxy) Do(ctx context.Context, r *Request) (*http.Response, error) {
	target, err := p.Resolve(ctx, r)
	if err != nil {
		return nil, err
	}

	if err := p.checkToolAllowlist(ctx, r); err != nil {
		return nil, err
	}

	upstream := target.URL
	if !strings.HasSuffix(upstream, "/") && r.Path != "" && !strings.HasPrefix(r.Path, "/") {
		upstream += "/"
	}
	if r.Path != "" {
		upstream += strings.TrimPrefix(r.Path, "/")
	}
	if r.Query != "" {
		upstream += "?" + r.Query
	}

	client, err := p.clientFor(target)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, r.Method, upstream, bytes.NewReader(r.Body))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadTarget, err)
	}
	// Hop-by-hop identity: the upstream sees the Gateway, not the caller.
	req.Header.Set("Accept", "application/json, text/event-stream")
	cred, err := p.credential(ctx, r)
	if err != nil {
		return nil, err
	}
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUpstream, err)
	}
	p.emit(r, target, resp.StatusCode)
	return resp, nil
}

// clientFor picks the transport: in-cluster policy targets may be plain
// http (the URL is compiled, not attacker-controlled); everything else
// is https-only through the SSRF dialer (§5.6).
func (p *Proxy) clientFor(target *policy.MCPTarget) (*http.Client, error) {
	if target.InCluster {
		if p.deps.PlainClient == nil {
			return http.DefaultClient, nil
		}
		return p.deps.PlainClient, nil
	}
	if !strings.HasPrefix(target.URL, "https://") {
		return nil, fmt.Errorf("%w: non-in-cluster upstreams are https-only", ErrBadTarget)
	}
	if p.deps.SSRFClient == nil {
		return nil, fmt.Errorf("%w: no SSRF transport configured", ErrBadTarget)
	}
	return p.deps.SSRFClient, nil
}

// checkToolAllowlist enforces the per-tool allowlist on JSON-RPC tool
// calls (§5.6): servers without a tools entry allow all tools.
func (p *Proxy) checkToolAllowlist(ctx context.Context, r *Request) error {
	if !strings.EqualFold(r.Method, http.MethodPost) || len(r.Body) == 0 {
		return nil
	}
	var wire struct {
		Method string `json:"method"`
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	if err := json.Unmarshal(r.Body, &wire); err != nil {
		return fmt.Errorf("%w: body is not JSON-RPC", ErrBadBody)
	}
	if wire.Method != "tools/call" || wire.Params.Name == "" {
		return nil
	}
	doc, err := p.deps.Policies.Get(ctx, r.Release.Digest)
	if err != nil {
		return fmt.Errorf("%w: policy unavailable", ErrDenied)
	}
	if !doc.MCPToolAllowed(r.Name, wire.Params.Name) {
		return ErrToolDenied
	}
	return nil
}

// credential resolves the upstream credential (§7.2: the Gateway is the
// sole reader; labeled per workspace). Absent credentials are fine — the
// upstream may be unauthenticated — but resolution failures other than
// "absent" fail closed.
func (p *Proxy) credential(ctx context.Context, r *Request) (string, error) {
	if p.deps.Keys == nil {
		return "", nil
	}
	cred, err := p.deps.Keys.Key(ctx, r.Workspace, "mcp-"+r.Name)
	if err != nil {
		if errors.Is(err, vault.ErrAbsent) {
			return "", nil
		}
		return "", fmt.Errorf("%w: credential resolution failed", ErrUpstream)
	}
	return cred, nil
}

// emit writes the class=mcp attribution record (§5.5). MCP calls carry
// no token usage; the record exists so Lens sees the egress event.
func (p *Proxy) emit(r *Request, target *policy.MCPTarget, status int) {
	if p.deps.Meter == nil {
		return
	}
	rec := &metering.Record{
		RequestID:   r.RequestID,
		TraceID:     r.TraceID,
		Class:       metering.ClassMCP,
		WorkspaceID: r.WorkspaceID,
		ProjectID:   r.ProjectID,
		Release:     r.Release,
		LeaseID:     r.LeaseID,
		Provider:    "mcp",
		Model:       target.Name,
		UsageSource: string(adapter.UsageEstimated),
		Attempts: []metering.Attempt{{
			Provider: target.Name,
			Model:    r.Path,
			Status:   attemptStatus(status),
		}},
		Enforcement: metering.Enforcement{Mode: "gateway", BudgetScopes: []string{"mcp/" + target.Name}},
	}
	p.deps.Meter.Emit(rec)
}

func attemptStatus(status int) string {
	if status >= 200 && status < 400 {
		return "ok"
	}
	return "failed"
}

// Drain reads and discards a body (tests, error paths).
func Drain(body io.Reader) { _, _ = io.Copy(io.Discard, body) }
