// Package policy models the compiled runtime-policy document the Gateway
// enforces (docs/design-gateway.md §5.3, §5.9).
//
// The document is the *only* input to allowlists, budgets, residency, and
// hop limits: the Gateway never computes budgets or allowlists itself,
// never merges partial policy (a document is used whole or not at all),
// and fails closed when the document backing a lease is missing or stale
// beyond 30 s.
package policy

import (
	"errors"
	"fmt"
)

// SchemaVersion is the wfpolicy/v1 document schema the Gateway consumes
// (Gate §5.9 plus the additive routing/telemetry/leaseAudiences fields).
const SchemaVersion = "wfpolicy/v1"

// GatewayProvider is the D10 platform pseudo-provider: a sandbox
// definition's modelProfile names "Gateway" (the sandbox routes through
// the Gateway, docs/design-gate.md §5.9 SandboxInput) and the upstream
// resolution is the Gateway's own — the router resolves it to a
// compiled-in adapter by model family.
const GatewayProvider = "Gateway"

// ErrUnavailable is the fail-closed condition: the compiled policy is
// missing, stale beyond 30 s, or the pull failed. Enforcement maps it to
// `429 policy-unavailable` — never best-effort allow.
var ErrUnavailable = errors.New("policy: unavailable (fail closed)")

// Candidate is one routing candidate the compiled policy permits.
type Candidate struct {
	Provider string `json:"provider"`
	Model    string `json:"model"`
	Region   string `json:"region,omitempty"`
}

// Routing is the resolved primary/fallback chain (§5.3): release model
// profile hints filtered through constraints at compile time.
type Routing struct {
	Mode      string      `json:"mode"` // gateway | direct
	Primary   *Candidate  `json:"primary,omitempty"`
	Fallbacks []Candidate `json:"fallbacks,omitempty"`
}

// DataResidency constrains eligible providers/regions.
type DataResidency struct {
	Providers []string `json:"providers,omitempty"`
	Regions   []string `json:"regions,omitempty"`
}

// Constraints come only from the compiled policy (§5.3).
type Constraints struct {
	ModelAllowlist []string      `json:"modelAllowlist,omitempty"`
	DataResidency  DataResidency `json:"dataResidency,omitempty"`
}

// Budget caps arrive pre-resolved from Gate (policy rules or the
// workspace default — never absent, never unlimited). Zero means "not
// configured at this scope", which the budget engine treats per its own
// fail-closed rules (§5.4) — a missing policy document is ErrUnavailable,
// never a free pass.
type Budget struct {
	PerRunMaxTokens    int64  `json:"perRunMaxTokens,omitempty"`
	PerDayTokens       int64  `json:"perDayTokens,omitempty"`
	CostPerMonthMicros int64  `json:"costPerMonthMicros,omitempty"`
	Action             string `json:"action,omitempty"` // reject (v0.x: only reject is enforced)
}

// Telemetry carries the workspace-level body-capture opt-in resolved by
// Gate (§7.4); the Gateway's default is off.
type Telemetry struct {
	BodyCapture bool `json:"bodyCapture"`
}

// MCPTarget is one allowlisted MCP server: resolution is the
// (workspace, name, digest) pin — mutable channels were resolved at
// deploy time and never re-resolve here (§5.6).
type MCPTarget struct {
	Workspace string `json:"workspace"`
	Name      string `json:"name"`
	Digest    string `json:"digest"`
	// URL is the upstream the Gateway dials for remote servers; in-cluster
	// Service DNS names are allowlisted explicitly (plain http only when
	// this entry is in-cluster, §5.6).
	URL       string `json:"url,omitempty"`
	InCluster bool   `json:"inCluster,omitempty"`
}

// MCPEgress is the default-deny allowlist plus optional per-tool allowlists
// (§5.6): tools[server] lists allowed tool names for that server; absent
// means all tools on an allowlisted server.
type MCPEgress struct {
	Allowlist []MCPTarget         `json:"allowlist,omitempty"`
	Tools     map[string][]string `json:"tools,omitempty"`
}

// A2APeer is one allowlisted A2A peer identity: a release reference
// (§5.7). Cross-workspace peers require an explicit policy entry.
type A2APeer struct {
	Workspace string `json:"workspace"`
	Release   string `json:"release"`
	Digest    string `json:"digest"`
}

// A2A is the loop-guard policy.
type A2A struct {
	// MaxHops bounds the chain; 0 means the Gateway default of 2.
	MaxHops int       `json:"maxHops,omitempty"`
	Peers   []A2APeer `json:"peers,omitempty"`
}

// Document is the whole compiled policy for one release digest. It is
// consumed whole or not at all (§5.9).
type Document struct {
	Schema         string      `json:"schema"`
	ReleaseRef     string      `json:"releaseRef"`
	ReleaseDigest  string      `json:"releaseDigest"`
	Mode           string      `json:"mode,omitempty"` // resolved routing mode
	Routing        Routing     `json:"routing"`
	Constraints    Constraints `json:"constraints"`
	Budget         Budget      `json:"budget"`
	Telemetry      Telemetry   `json:"telemetry"`
	MCPEgress      MCPEgress   `json:"mcpEgress"`
	A2A            A2A         `json:"a2a"`
	LeaseAudiences []string    `json:"leaseAudiences,omitempty"`
	PolicySetHash  string      `json:"policySetHash"`
	DecisionID     string      `json:"decisionId,omitempty"`
	// Attribution (co-owned with Gate's compile): the derived
	// workspace/project for the release, UUIDs. Optional — Gate omits
	// both when unknown, and the lease path fails closed on an absent
	// workspace (attribution is derived, never declared). Wire names
	// are snake_case per the gate compile pin.
	WorkspaceID string `json:"workspace_id,omitempty"`
	ProjectID   string `json:"project_id,omitempty"`
}

// Validate checks the structural invariants for *use* (not compile-time
// completeness — Gate owns compilation; the Gateway refuses documents it
// cannot bind to the request).
func (d *Document) Validate(releaseDigest string) error {
	if d == nil {
		return ErrUnavailable
	}
	if d.Schema != SchemaVersion {
		return fmt.Errorf("policy: schema %q, want %q", d.Schema, SchemaVersion)
	}
	if d.ReleaseDigest != releaseDigest {
		return fmt.Errorf("policy: document digest %q does not match release %q", d.ReleaseDigest, releaseDigest)
	}
	return nil
}

// ModelAllowed reports whether model satisfies the allowlist (an
// empty allowlist denies — deny-by-default).
func (d *Document) ModelAllowed(model string) bool {
	for _, m := range d.Constraints.ModelAllowlist {
		if m == model {
			return true
		}
	}
	return false
}

// ProviderAllowed reports whether the provider satisfies data residency.
func (d *Document) ProviderAllowed(provider string) bool {
	providers := d.Constraints.DataResidency.Providers
	if len(providers) == 0 {
		return true // no residency constraint configured
	}
	for _, p := range providers {
		if p == provider {
			return true
		}
	}
	return false
}

// RegionAllowed reports whether the region satisfies data residency.
func (d *Document) RegionAllowed(region string) bool {
	regions := d.Constraints.DataResidency.Regions
	if len(regions) == 0 {
		return true
	}
	for _, r := range regions {
		if r == region {
			return true
		}
	}
	return false
}

// MCPAllowed resolves the (workspace, name, digest) pin against the
// allowlist — default deny.
func (d *Document) MCPAllowed(workspace, name, digest string) (MCPTarget, bool) {
	for _, t := range d.MCPEgress.Allowlist {
		if t.Workspace == workspace && t.Name == name && t.Digest == digest {
			return t, true
		}
	}
	return MCPTarget{}, false
}

// MCPToolAllowed applies the per-tool allowlist for a server (§5.6);
// absent list = all tools allowed on an allowlisted server.
func (d *Document) MCPToolAllowed(server, tool string) bool {
	tools, ok := d.MCPEgress.Tools[server]
	if !ok || len(tools) == 0 {
		return true
	}
	for _, n := range tools {
		if n == tool {
			return true
		}
	}
	return false
}

// A2APeerAllowed resolves a peer against the allowlist — default deny.
func (d *Document) A2APeerAllowed(p A2APeer) bool {
	for _, w := range d.A2A.Peers {
		if w == p {
			return true
		}
	}
	return false
}

// MaxHops returns the policy's hop bound or the default of 2.
func (d *Document) MaxHops() int {
	if d.A2A.MaxHops > 0 {
		return d.A2A.MaxHops
	}
	return 2
}
