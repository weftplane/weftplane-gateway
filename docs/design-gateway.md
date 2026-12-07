# Weftplane Gateway — Design

> Design record for weftplane-gateway. Platform-wide context: [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md). Sibling records: [design-core.md](https://github.com/weftplane/weftplane-core/blob/main/docs/design-core.md), [design-registry.md](https://github.com/weftplane/weftplane-registry/blob/main/docs/design-registry.md), [design-operator.md](https://github.com/weftplane/weftplane-operator/blob/main/docs/design-operator.md), [design-gate.md](https://github.com/weftplane/weftplane-gate/blob/main/docs/design-gate.md), [design-fleet.md](https://github.com/weftplane/weftplane-fleet/blob/main/docs/design-fleet.md), [design-lens.md](https://github.com/weftplane/weftplane-lens/blob/main/docs/design.md), [design-cli.md](https://github.com/weftplane/weftplane-cli/blob/main/docs/design-cli.md).

---

## 1. Purpose

Weftplane Gateway (`weftplane-gateway`) is the platform's **agent data path** ([design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md) §6.2.3): every model call, MCP tool call, and A2A exchange that a rendered agent makes transits the Gateway unless a release explicitly opts out. It owns:

1. **The agent-facing data-path API**: model routing, the MCP gateway contract, and the A2A endpoint (consumers: agents at runtime, Studio; see [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md) §9).
2. **Model routing**: provider adapters (Anthropic, OpenAI, Azure OpenAI at v1.0.0), policy-constrained failover, per-release routing rules.
3. **Token budget caps and metering**: pre-request enforcement and post-response reconciliation of per-run/per-window budgets, and the versioned attribution payload that Lens ingests (token spend attributed per release within 5% of provider-reported usage).
4. **Runtime egress enforcement**: the named enforcing component for all Gateway-proxied traffic classes — default-deny MCP/A2A egress, private/link-local/metadata-range blocking, DNS-rebinding rejection, per-connection IP pinning. §7.3 fixes the full enforcement matrix per rendered agent path, coordinated with `design-operator.md`.
5. **Agent-facing authentication**: lease-bound, short-lived scoped tokens; the Gateway is the sole reader of model-provider keys.

Non-goals: the Gateway never executes agents, stores artifacts (the Registry owns artifact storage), evaluates policy (Gate compiles and distributes runtime policy; the Gateway enforces it), writes telemetry storage directly (Lens owns telemetry storage; the Gateway emits via the Lens ingest API), or proxies human/CI traffic (that is Core's edge).

Normative platform requirements adopted throughout: the common API conventions, mTLS/SPIFFE/NetworkPolicy/DB-role isolation, default-deny egress, policy-constrained failover, the rate-limit ownership split, telemetry redaction at emission, gateway token invariants, budget defaults and staleness bounds, the A2A loop guard, and provider-key custody. Each is elaborated in the sections below.

## 2. Goals and Non-Goals

### 2.1 Goals

| # | Goal |
|---|---|
| 1 | Route model traffic to **≥ 3 providers** (Anthropic, OpenAI, Azure OpenAI) through one adapter interface, with policy-constrained failover and no provider lock-in at the release level. |
| 2 | Enforce token budgets per run and per window at two points — pre-request estimate and post-response actual — failing closed when budget state is stale beyond 30 s, and return RFC 9457 `429`/`403` problems with machine-readable budget context. |
| 3 | Attribute token spend per release within 5% of provider-reported usage, emitting a versioned attribution payload (§5.5) that is Lens's ingestion contract. |
| 4 | Proxy MCP traffic with default-deny egress per the compiled runtime policy, SSRF defenses on every dial, and per-connection IP pinning; same guarantees for A2A plus the loop guard. |
| 5 | Serve as the named enforcing component for every proxied traffic class, with the Operator-rendered `EgressPolicy`/NetworkPolicy covering the remainder (§7.3). |
| 6 | Authenticate all agent traffic with lease-bound tokens (≤ 15 min, ES256, `kid` rotation, lease-bound, invalid on lease removal); provider keys never leave the Gateway on the default path. |
| 7 | Keep proxy overhead p99 < 25 ms excluding provider latency (§3.4), via in-memory policy/budget caches, streaming pass-through, and write-behind metering. |
| 8 | Emit redacted telemetry only: no prompt/response bodies by default, Authorization material never recorded. |

### 2.2 Non-Goals

1. **Policy evaluation.** Gate compiles the per-agent runtime policy (`design-gate.md` §5.9); the Gateway evaluates nothing beyond enforcing the compiled document. Runtime *decisions* it makes mechanically (failover eligibility, budget math, SSRF blocks) are recorded as events, not policy.
2. **Cost analytics and storage.** Lens owns ClickHouse, retention, and the query API. The Gateway emits; it never reads or writes telemetry stores.
3. **Model serving, prompt caching, embeddings pipelines.** Pure routing/proxying.
4. **MCP server hosting.** Image-sourced MCP servers are Operator-rendered Deployments; the Gateway proxies *to* them per policy but never runs them.
5. **Human/CI API traffic.** Core's edge owns REST/CLI rate limits and authz; Studio reaches the Gateway as a data-path consumer with a service-principal lease, not through Core.
6. **Workflow orchestration** (AgentWorkflow — post-GA).

## 3. Architecture

### 3.1 Internal decomposition

```
   agent pods (workload cluster, egress TLS)        Studio / CI (service-principal lease)
        │ :8443 token-auth listener                     │ :8443
        ▼                                               ▼
 ┌──────────────────────────── weftplane-gateway ────────────────────────────┐
 │ ┌──────────────────────────────────────────────────────────────────────┐ │
 │ │ middleware: request-id · traceparent · authn(lease/JWT) · authz      │ │
 │ │  (compiled-policy + deny-by-default) · ratelimit · problem+json      │ │
 │ └──────────────────────────────────────────────────────────────────────┘ │
 │  ┌────────────┐ ┌──────────────┐ ┌─────────────┐ ┌────────────────────┐ │
 │  │ Router     │ │ Budget       │ │ MCP gateway │ │ A2A endpoint       │ │
 │  │ (adapters, │ │ (reserve/    │ │ (allowlist, │ │ (hop guard, origin │ │
 │  │ failover)  │ │ reconcile)   │ │ SSRF, dial) │ │ attribution)       │ │
 │  └─────┬──────┘ └──────┬───────┘ └──────┬──────┘ └─────────┬──────────┘ │
 │  ┌─────▼───────────────▼────────────────▼──────────────────▼──────────┐ │
 │  │ Metering emitter (redaction hook → OTel + usage records)           │ │
 │  └───────────────────────────┬────────────────────────────────────────┘ │
 │  ┌────────────┐ ┌────────────┐ │  ┌───────────────────────────────────┐  │
 │  │ Lease svc  │ │ Policy     │ │  │ Provider key vault reader         │  │
 │  │ (token     │ │ cache      │ │  │ (labeled Secrets / ESO)           │  │
 │  │ exchange,  │ │ (wfpolicy, │ │  └───────────────────────────────────┘  │
 │  │ JWKS)      │ │ 30 s TTL)  │ │                                         │
 │  └────────────┘ └─────┬──────┘ │  :9443 ConnectRPC mTLS (sa/*): policy   │
 └───────────────────────┼────────┘  pull (Gate), events (Core), ops :8081 │
                         ▼                                                 │
        Postgres (`gateway` schema, own DB role)          Lens ingest ◀┘
        provider APIs :443 (egress, per-adapter)          apiserver watch (CRs, read-only)
```

| Module | Responsibility | Notes |
|---|---|---|
| Router | Provider-adapter fan-out: request shaping, failover chain, retries, streaming pass-through | §5.2; adapters compiled-in, registered by name |
| Budget | Pre-request reservation (estimate) + post-response reconcile (actual); per-scope counters | §5.4; in-memory ledger, write-behind to Postgres |
| Metering emitter | Builds the §5.5 attribution payload; redaction hook upstream of all emission | §7.4; OTel spans + batched usage records to Lens ingest |
| MCP gateway | Terminates MCP (`STREAMABLE_HTTP`/SSE) from agents, resolves upstream from `MCPArtifact` CRs, enforces allowlist + SSRF, dials upstream | §5.6; IP pinning per connection |
| A2A endpoint | Terminates A2A calls, enforces hop depth, rewrites origin/hop headers, attributes to originating budget | §5.7 |
| Lease svc | Issues/validates lease-scoped tokens; token exchange for Studio/CI; JWKS publication + `kid` rotation | §5.8 |
| Policy cache | Pulls `wfpolicy/v1` documents from Gate (30 s max staleness); CR informer for `AgentRelease`/`AgentDefinition`/`MCPArtifact` | §5.9; negative caching; fail-closed on staleness |
| Key vault reader | Reads provider keys and MCP upstream credentials from labeled Secrets (or ESO→Vault/ASM/KeyVault) | §7.2; the Gateway is the only reader |

### 3.2 Placement in the platform (T0–T3)

The Gateway is a **management-plane component**: a single stateless Deployment `weftplane-gateway` in `weftplane-system` (replicas 2–N), per [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md) §7. All agent connectivity is *outbound* from workload clusters to the Gateway (the platform trust-boundary rule) — the Gateway never dials into workload clusters. Consequences:

- **T0/T1 (co-located agents):** agent pods reach the Gateway in-cluster (`gateway.weftplane-system.svc`). The §7.3 NetworkPolicy on agent namespaces allows exactly: DNS, the Gateway Service, and in-cluster MCP allowlist destinations.
- **T2/T3 (workload clusters):** agent pods reach the Gateway through its agent-facing listener (`:8443`) published via the management-cluster ingress (TCP/TLS passthrough). In-cluster MCP servers deployed by the Operator in workload clusters are **not** reachable from the management cluster, so in-cluster MCP traffic is agent→server *within* the workload cluster and is enforced by the rendered `EgressPolicy`/NetworkPolicy — this is why §7.3's enforcement matrix splits proxied vs in-cluster classes.
- **Operator co-residency:** the Operator runs in workload clusters and dials the Gateway `:9443` mTLS as the lease refresher (§5.8) — an explicitly sanctioned workload→management egress, consistent with the trust-boundary rule.

### 3.3 Request paths

Mapping to [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md) §6.2: the Gateway owns the **data path (§6.2.3)** only — `agent pod → Gateway → external providers/servers`. Two model paths exist:

1. **Proxied path (default).** The adapter renders the runtime `ModelConfig.baseUrl` pointing at the Gateway; the runtime presents its lease token (§5.8). The Gateway meters (§5.5), enforces budgets (§5.4), and failovers (§5.2). Provider keys never reach the runtime.
2. **Direct path (explicit opt-out).** `routing: direct` on the resolved model profile: the runtime receives the provider key via `secretKeyRef` (kubelet-side resolution, `design-operator.md` §5.3) and dials the provider itself. Attribution then relies on agent-emitted OTel; **pre-request budget enforcement does not apply** on this path — admission-time budget policy (the `wp.declaredBudgetWithin` check, `design-gate.md` §5.3) and release policy are the only guards. Gate packs may deny `direct` routing (e.g., where runtime budget caps are mandatory); GitOps-delivered releases default to `direct` until the lease Secret is delivered through that channel (§5.8; open question in §11).

MCP: proxied for `remote`/`stdio`-descriptor servers (referenced only, `design-operator.md` §4.6) and for `image`-sourced servers only when the agent calls them from outside their cluster (rare; T2 agents use the in-cluster class, §7.3). A2A: always proxied.

### 3.4 SLO engineering

| SLO | Mechanism |
|---|---|
| Gateway added latency p99 < 25 ms (proxy path, excl. provider) | Policy + budget decisions from in-memory caches (no hot-path Postgres reads); metering is write-behind (buffered, async flush); streaming is pass-through after header rewrite (no buffering of bodies); provider connections pre-warmed/keep-alive per adapter |
| Availability (T2) | ≥ 2 replicas, PDB `minAvailable: 1`; stateless request path — all durable state in Postgres (`gateway` schema) or Lens; graceful drain for in-flight streams (max drain 30 s, streams longer than that are failed over at the provider connection level, not the client one) |
| 5% attribution accuracy | Metering counts **provider-reported usage** (response `usage` blocks; streaming final-chunk aware, §5.5) — never a local estimate when the provider reports; local estimates are a flagged fallback (`usage_source: estimated`) only |

The 25 ms budget decomposes as: authn/lease check ≤ 2 ms (JWKS-cached JWT verify), policy lookup ≤ 1 ms (in-memory, keyed by lease), budget reserve ≤ 3 ms (in-memory ledger), routing decision ≤ 2 ms, emission enqueue ≤ 2 ms (buffered), HTTP hop framing ≤ 15 ms headroom. Any code path that would exceed this must move work off the request path (write-behind, pre-computation) rather than relax the SLO.

## 4. Data model

### 4.1 `gateway` schema

Postgres, accessed via sqlc; UUIDv7 PKs; `jsonb` payloads; `timestamptz` (per the platform API conventions). The Gateway's distinct least-privilege DB role writes **exactly this schema**; ClickHouse is never written directly (telemetry rows belong to Lens; the Gateway POSTs to the Lens ingest API, §5.5).

```sql
create table gateway.leases (                  -- agent identities
  id uuid primary key,                         -- uuidv7
  release_ref text not null,                   -- "{cluster}/{namespace}/{name}"
  release_digest text not null,                -- sha256:… pin; policy keyed by this
  workspace_id uuid not null,
  project_id uuid,
  audience text not null,                      -- "model" | "mcp" | "a2a" | comma-list
  token_hash bytea not null unique,            -- sha256 of the lease credential value
  status text not null default 'active',       -- active|expired|revoked
  created_at timestamptz not null default now(),
  expires_at timestamptz,                      -- null = release-lifetime (revoked on release delete)
  revoked_at timestamptz
);
create index on gateway.leases (release_ref);
create index on gateway.leases (status) where status = 'active';

create table gateway.budget_counters (         -- budget enforcement state; monthly range partitions on window_start
  scope text not null,                         -- "release/{ref}" | "project/{id}" | "workspace/{id}"
  window text not null,                        -- "run" | "day" | "month"
  window_start timestamptz not null,
  tokens_in bigint not null default 0,
  tokens_out bigint not null default 0,
  cost_micros bigint not null default 0,       -- integer micros; currency fixed to price-table currency
  reservations bigint not null default 0,      -- outstanding holds (see §5.4)
  updated_at timestamptz not null default now(),
  primary key (scope, window, window_start)
) partition by range (window_start);

create table gateway.usage_outbox (            -- write-behind metering (§5.5); flushed to Lens ingest
  id uuid primary key,                         -- uuidv7
  emitted_at timestamptz not null default now(),
  flushed_at timestamptz,
  payload jsonb not null,                      -- usage.v1 record; schema_version inside
  primary key (id, emitted_at)
) partition by range (emitted_at);
create index on gateway.usage_outbox (flushed_at) where flushed_at is null;

create table gateway.price_tables (            -- cost basis (§5.5); versioned, append-only
  version int not null,
  provider text not null,
  model text not null,
  effective_from date not null,
  input_micros_per_mtok bigint not null,       -- USD micros per 1M tokens
  output_micros_per_mtok bigint not null,
  currency text not null default 'USD',
  source text not null,                        -- "bundled" | "admin"
  primary key (version, provider, model, effective_from)
);

create table gateway.request_log (             -- low-volume decision/audit rows (denies, failovers, SSRF blocks)
  id uuid primary key,
  time timestamptz not null default now(),
  request_id text not null,                    -- X-Request-Id
  lease_id uuid,
  release_digest text,
  class text not null,                         -- "model" | "mcp" | "a2a" | "auth"
  outcome text not null,                       -- "allowed" | "denied" | "failed_over" | "blocked"
  reason text not null,                        -- rule/slug, e.g. "policy-unavailable", "budget-exceeded"
  detail jsonb not null default '{}'
) partition by range (time);
create index on gateway.request_log (time);
```

Retention: `usage_outbox` rows are purged once flushed and acknowledged by Lens (default 24 h); `request_log` partitions follow the platform audit-export cadence (denies are additionally mirrored to Core's event hub as low-volume `io.weftplane.gateway.decision` CloudEvents, §5.5). Budget counters roll per window; `run` rows are deleted at release end.

## 5. Interfaces and APIs

### 5.1 Conventions

- **Listeners:** `:8443` — agent/Studio-facing TLS (server cert from the platform CA; clients authenticate with lease tokens or exchanged JWTs, never mTLS). `:9443` — internal ConnectRPC over mTLS (identity `sa/gateway`): policy pull from Gate, lease-refresh API for the Operator, decision-event delivery to Core. `:8081` — ops (`/healthz`, `/readyz`, `/metrics`).
- REST/JSON with OpenAPI 3.1 for the agent-facing surface; ConnectRPC internally. Errors are RFC 9457 `application/problem+json` with `type` URIs under `https://weftplane.io/problems/…` and extension members `requestId`, `ruleIds`, `details`. Gateway-owned slugs: `a2a-loop-exceeded`, `a2a-peer-not-allowed`, `a2a-unreachable`, `budget-exceeded`, `budget-unavailable`, `cost-exceeded`, `lease-invalid`, `mcp-not-allowed`, `mcp-unavailable`, `model-not-allowed`, `policy-unavailable`, `provider-unavailable`, `rate-limited`, `tool-not-allowed`.
- Every response carries `X-Request-Id`; W3C `traceparent` is propagated inbound to providers (provider trace IDs recorded in the §5.5 payload). `Idempotency-Key` is accepted on the non-streaming completion endpoint (§5.2) — a retried key returns the recorded response without a second provider call.
- All agent-facing endpoints are deny-by-default: a request whose lease does not resolve to an active lease record, or whose compiled policy is missing/stale, is denied (`lease-invalid` / `policy-unavailable`), never best-effort allowed.

**Endpoint inventory:**

| Endpoint (agent-facing, :8443) | Purpose |
|---|---|
| `POST /v1/token/exchange` | Credential exchange → lease-scoped token (§5.8) |
| `GET /v1/leases/self` | Lease introspection (audiences, expiry, budget snapshot) |
| `POST /v1/providers/{provider}/{model}/…` | Model routing surface — provider-shaped passthrough (chat/completions, messages) + a provider-neutral `/v1/infer` shape (§5.2) |
| `POST /v1/mcp/{workspace}/{name}/{digest}/…` | MCP proxy surface — MCP JSON-RPC over STREAMABLE_HTTP/SSE (§5.6) |
| `POST /v1/a2a/…` | A2A endpoint per §5.7 |
| `GET /.well-known/jwks.json` | JWKS for gateway-issued tokens (internal networks only) |

Internal (:9443, mTLS `sa/*`): `runtimepolicy.v1` pull (`design-gate.md` §5.9), `lease.v1` refresh (Operator), `events.v1` decision delivery (Core). `events.v1` is a **Gateway→Core push** (ConnectRPC client on the Gateway; Core's hub ingests).

### 5.2 Provider adapters and model routing

**Providers (three at v1.0.0):** Anthropic, OpenAI, Azure OpenAI — all present in kagent's `ModelConfig` provider enum (`design-operator.md` §5.3), so both paths render natively. Each adapter implements one Go interface:

```go
type ProviderAdapter interface {
    Provider() string                                   // "anthropic" | "openai" | "azure-openai"
    Capabilities() Capabilities                        // streaming, tool-use, vision, count-tokens, usage-in-stream
    ShapeRequest(ctx, NeutralRequest, ResolvedRouting) (ProviderRequest, error)
    Dial(ctx, ProviderRequest) (ProviderStream, error) // includes per-attempt timeout policy
    ParseUsage(ProviderResponse) (Usage, bool)         // tokens in/out, cache tokens, provider request id
    CostBasis(Usage, Model, PriceTable) (CostBasis, error)
}
```

Adapters are compiled-in and registered by name; adding a provider is additive and does not change the agent-facing surface. Provider API keys are resolved per request from the vault reader (§7.2) — never from request input, never cached beyond an in-memory TTL of 5 minutes.

**Routing surface.** Agents call the provider-shaped passthrough (`/v1/providers/anthropic/v1/messages`, `/v1/providers/openai/v1/chat/completions`, …) or the provider-neutral `/v1/infer` (Studio, eval harnesses). The passthrough shapes are the providers' wire formats, version-pinned per release (the Gateway translates; upstream churn is tracked in §11) — the Gateway does not *interpret* model payloads beyond usage extraction and redaction scanning.

**Failover, timeout, retry policy (policy-constrained):**

| Aspect | Rule |
|---|---|
| Eligibility | A fallback provider/model is eligible **only if** the release's compiled policy permits it: model allowlist ∩ data-residency provider/region constraints (`fallbackPolicy: constrained`). Outside constraints → fail closed with an audited decision (§6.1). |
| Failover triggers | Provider `429`/`529` (overloaded), `5xx`, TLS/connection errors, timeout. Never on `4xx` request errors (except `408`), never after the client disconnected. |
| Retry budget | Per attempt: connect 5 s, time-to-first-byte 30 s, overall deadline from the resolved routing config (default 120 s). Per call: max 2 retries per provider, exponential backoff + jitter (1 s base, ×4, 10% jitter), max 3 providers touched. |
| Streaming | Failover is attempted only **before the first token** is emitted to the client; after first token, the call fails visibly (§11). Streaming always requests provider usage in the final chunk (Anthropic `message_delta` usage; OpenAI `stream_options.include_usage`). |
| Metering vs billing | Every provider attempt that consumed tokens is metered and charged (meter == bill) — retries are *not* free; the failover decision is recorded with per-attempt usage. |
| Client semantics | On final failure: `502`/`504` problem+json (`provider-unavailable`) with `requestId`; the original provider error body is **not** proxied raw (it may embed prompt fragments) — a sanitized summary only (§7.4). |

**Health:** each adapter keeps a circuit-breaker per (provider, region): 5 consecutive transport/5xx failures open the breaker for 30 s (half-open probe); breaker state feeds failover ordering. Provider rate-limit headers (`retry-after`) are honored and propagated as advisory backoff to callers.

### 5.3 Per-release routing configuration (resolved)

The Gateway enforces a **resolved routing configuration** assembled per request from three sources (precedence: compiled policy > release routing > workspace defaults):

```json
{
  "schema": "wfrouting/v1",
  "releaseRef": { "cluster": "prod", "namespace": "ai-agents", "name": "sre-assistant-prod" },
  "releaseDigest": "sha256:…",
  "mode": "gateway",                          // gateway | direct
  "primary": { "provider": "anthropic", "model": "claude-sonnet-5-5", "region": "eu" },
  "fallbacks": [ { "provider": "openai", "model": "gpt-5.2" } ],
  "constraints": { "modelAllowlist": ["claude-sonnet-5-5", "claude-opus-5-5"],
                   "dataResidency": { "providers": ["anthropic", "openai"], "regions": ["eu"] } },
  "budget": { "perRunMaxTokens": 200000, "perDayTokens": 5000000, "action": "reject" },
  "telemetry": { "bodyCapture": false },
  "policySetHash": "sha256:…", "decisionId": "0192…"
}
```

- `constraints` and `budget` come **only** from the compiled runtime policy (`design-gate.md` §5.9 — the Gateway never computes budgets or allowlists itself; workspace defaults arrive pre-resolved in the document).
- `primary`/`fallbacks` come from the release's model profile routing hints (`AgentDefinition.modelProfile`), filtered through `constraints`. The CRD field additions to `modelProfile` (routing hints: `mode`, `fallbacks[]`) are **Operator-owned** CRD fields (documented in `design-operator.md`).
- `mode: direct` renders the runtime with the provider key via `secretKeyRef` (`design-operator.md` §5.3); the Gateway records the mode in the lease so metering can label the gap (§5.5 `enforcement: "direct"`).

### 5.4 Token budgets: object model and enforcement

**Budget object model.** Budgets are *policy*, not Gateway config: values arrive exclusively inside the compiled runtime policy (`design-gate.md` §5.9), which resolves them from `AgentPolicy` rules and — for agents with no resolvable budget policy — the **workspace default budget** (Core-owned quota definition, delivered via Gate's compile step so the single-source rule holds). A budget is never absent and never unlimited:

| Dimension | Scope | Window | Source |
|---|---|---|---|
| Per-run | release (+ originating agent for A2A, §5.7) | single request chain | `tokenBudget.perRunMax` (policy or workspace default) |
| Per-day | release, project, workspace | UTC day | policy rules; workspace default at workspace scope |
| Cost (optional) | workspace | month | policy rules; enforced against §5.5 `cost_basis` |

**Enforcement points.**

1. **Pre-request (estimate + reservation).** Before dialing a provider the Gateway computes `estimate = prompt_tokens_est + max_tokens` (prompt estimated with the provider's tokenizer where the adapter exposes `count-tokens`; otherwise a conservative BPE approximation with a 15% safety margin). It takes an **optimistic reservation** against all applicable scopes in the in-memory ledger (per-replica, deterministic partitioning by release hash — no cross-replica lock) and persists it to `gateway.budget_counters.reservations` **synchronously** (single indexed UPDATE; only the post-response reconcile is batched write-behind). If the synchronous UPDATE cannot meet the §3.4 latency budget, the Gateway reserves locally and marks the request `budget-degraded` until the UPDATE confirms — it never skips the persist silently (a crash-lost reservation under-counts committed+reserved, a fail-open window). If `estimate + committed > cap` for any scope → deny **before** dialing (no provider cost incurred).
2. **Post-response (actual + reconcile).** On provider response, actual usage (§5.5) replaces the reservation: committed tokens increase by `actual`, the reservation is released, and the delta between estimate and actual is returned to (or additionally charged against) the budget. Failed calls release reservations for attempts the provider did not bill; provider-billed failed attempts are charged (meter == bill).
3. **Crash safety.** Reservations expire after `max(2× overall deadline, 10 min)`; a recovery sweep on replica start reclaims expired holds from `budget_counters`. Postgres is the durable truth; the in-memory ledger is an optimization.

**Exceeded semantics.** Denials return RFC 9457 `429` with `type: https://weftplane.io/problems/budget-exceeded` and `details: { scope, window, limit, committed, reserved, resetAt }`. `Retry-After: resetAt` is set. A **cost** budget breach returns `402` `cost-exceeded` — both are recorded as `request_log` rows and, for the first denial per (scope, window), as an `io.weftplane.gateway.decision` event (§5.5) so operators can alert on burn-down rather than every call.

**Fail-closed.** The Gateway caches budget state with a **maximum staleness of 30 s**: if the compiled policy document backing a lease is older than 30 s (or a counter refresh fails and the local view is older than 30 s), enforcement fails closed — `429` `budget-unavailable` with the unevaluated scope named. There is no fail-open path; an agent that cannot get fresh budget state cannot spend.

**Concurrency.** Per-release concurrent request cap (default 10, policy-overridable) bounds reservation fan-out so a parallel agent run cannot outrun the optimistic ledger; excess concurrency gets `429` `rate-limited` (§7.5).

### 5.5 Metering attribution payload (Lens ingestion contract)

Every provider attempt, MCP tool call, and A2A hop produces one attribution record. This attribute set is the **producer contract that Lens ingests** (Lens owns storage, retention, and the query API; the attribute *names* align with Lens's `llm.call`/`tool.call` semantic conventions — cross-ref `design-lens.md`). The payload is **versioned**: integer `usage_schema_version` (additive within a major; breaking changes bump the major version) with schema at `https://weftplane.io/schemas/gateway/usage/v1.json`.

```json
{
  "usage_schema_version": 1,
  "time": "2026-11-16T12:00:00Z",
  "request_id": "…",                       // X-Request-Id; correlates to Core/Gate audit chains
  "trace_id": "…",                          // W3C traceparent (client-supplied or gateway-generated)
  "class": "model",                         // model | mcp | a2a
  "workspace_id": "…", "project_id": "…",   // attribution (originating agent's budget)
  "release": { "cluster": "prod", "namespace": "ai-agents", "name": "sre-assistant-prod",
               "digest": "sha256:…" },
  "lease_id": "…",
  "provider": "anthropic", "model": "claude-sonnet-5-5", "region": "eu",
  "tokens_in": 1234, "tokens_out": 567, "cache_read_tokens": 0, "cache_write_tokens": 0,
  "usage_source": "provider-reported",      // provider-reported | estimated (flagged fallback)
  "attempts": [ { "provider": "anthropic", "model": "claude-sonnet-5-5", "status": "ok",
                  "tokens_in": 1234, "tokens_out": 567, "provider_request_id": "req_…",
                  "latency_ms": 812 } ],
  "cost": { "currency": "USD", "amount_micros": 9876, "price_table_version": 7 },
  "enforcement": { "mode": "gateway", "budget_scopes": ["release/prod/ai-agents/sre-assistant-prod", "workspace/acme"],
                   "failover": false, "rate_limited": false }
}
```

**Delivery.** Two carriers, both post-redaction-hook (§7.4):

1. **OTel spans** — `llm.call` / `tool.call` spans exported via the platform OTel pipeline; the Gateway injects the attributes above as span attributes **even for non-instrumented agents** — this is the proxy-side metering fallback that guarantees cost data.
2. **Batched usage records** — the JSON record above, batched (default 100 records / 2 s) and POSTed to the **Lens ingest API** (producer side; transport and authn are Lens-owned). Write-behind through `gateway.usage_outbox`; flush failures retry with backoff and surface on `/metrics` (`gateway_usage_flush_backlog`). The Gateway **never** writes ClickHouse.

**Cost basis.** `cost` is computed at emission from the versioned `gateway.price_tables` (bundled YAML, admin-updatable; see §11). Price tables are append-only; `price_table_version` pins the basis so Lens can recompute when tables are corrected. Token counts are provider-reported (streaming final-chunk aware, §5.2); `estimated` records are always flagged so the 5% accuracy test (§8) can exclude/attribute them.

**Decision events (low volume).** Denies, fail-closed events, SSRF blocks, and policy-constrained failover refusals are emitted as CloudEvents 1.0, `type: io.weftplane.gateway.decision`, `wefteventversion: 1`, delivered to Core's event hub (schema `https://weftplane.io/schemas/gateway/decision/v1.json`; payload: decision, rule/slug, release digest, request id). The audited policy-decision event for a refused fallback is Gate's own `policy.decided` (Gate owns policy audit); the Gateway's `gateway.decision` records the *enforcement* fact and carries `decisionId` when one exists.

### 5.6 MCP gateway

**Registry integration.** MCP server definitions reach the Gateway through **CRs, not Registry calls** (the platform's hub-and-spoke rule — the Gateway is not a Registry consumer): the Gateway runs a read-only informer over `MCPArtifact` (and `AgentRelease`/`AgentDefinition`) with the same CRD schema source as the Operator. Resolution key is `(workspace, name, digest)` — the digest pin is mandatory everywhere (a platform-wide rule); mutable channels are resolved at deploy time by the Operator and never re-resolved here.

**Proxy endpoints.** The adapter renders kagent `RemoteMCPServer.url` (and the custom-agent equivalent) pointing at the Gateway:

```
https://<gateway-agent>:8443/mcp/v1/{workspace}/{name}/{full-sha256-digest}
```

The Gateway terminates MCP (`STREAMABLE_HTTP` default, `SSE` supported — protocol per the pinned MCP version, §11) and dials the true upstream URL taken from the `MCPArtifact` descriptor. Per call, before dialing:

1. **Lease + allowlist:** the caller's lease must be active, and the target MCP server must be in the compiled policy's `mcpEgress.allowlist` — default `deny`. Denials: `403` `mcp-not-allowed`, logged to `request_log`, counted in metrics.
2. **SSRF defenses (the platform-wide range-set):** resolve the upstream host; reject private, link-local, loopback, unique-local, and cloud-metadata ranges (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16` incl. `169.254.169.254`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`); reject resolution producing multiple address families where any is blocked; **pin the validated IP for the connection** (dial the pinned IP with SNI/Host preserved) so DNS rebinding cannot win a TOCTOU.
3. **Upstream dial:** only `https://` (or in-cluster `http://` Service DNS names explicitly allowlisted by policy — private-cluster traffic that never leaves the VPC may be plain HTTP only when the allowlist entry itself is in-cluster); mTLS to upstream when the descriptor requires client certs (cert material from the vault reader, §7.2).
4. **Metering:** one `tool.call` attribution record per tool invocation, redacted (§7.4).

**Tool-call policy hooks.** Per-agent per-tool allowlists, when present in the compiled policy (`mcpEgress.tools[server][tool]`), are enforced by the Gateway at the proxy: non-allowlisted tool invocations are denied `tool-not-allowed` with the tool name in `details`. `requireApproval` on sensitive tools is enforced **by the kagent runtime** (its native `tools[].mcp.requireApproval`; `design-operator.md` §5.3) or the agent itself — the Gateway records but does not gate on it (human-in-the-loop approval on the data path is a Gate approval flow; data-path approval integration is deferred as non-blocking).

**stdio MCP.** stdio servers run as subprocesses of the agent runtime; there is nothing for the Gateway to proxy and no network egress from the Gateway's perspective. The `stdio` transport is **referenced, not proxied**; sandboxing of stdio subprocesses is an open question (§11).

**Upstream auth.** For gateway-proxied MCP, upstream credentials (`headersFrom[].secretKeyRef` in the descriptor) are provisioned as Secrets **in the management cluster** (`weftplane-keys` namespace, workspace-labeled — §7.2) and resolved by the vault reader at dial time; they are never sent to the agent. The proxied endpoint authenticates the *agent* with its lease token (§5.8), not with upstream credentials. Direct-path MCP (in-cluster class) uses the workload-cluster Secrets per `design-operator.md` §5.3 — the two residences are distinct by design.

### 5.7 A2A endpoint

Agent-to-agent calls traverse `POST /v1/a2a/…` (A2A protocol, version-pinned per release — the Gateway translates rather than adopting upstream wire changes; §11). Rules:

- **Peer allowlist:** an agent may call only A2A peers on its compiled policy's allowlist (default deny). Peer identities are release references `(workspace, release name, digest)`; cross-workspace peers require an explicit policy entry (workspace-visibility rules in the platform design). SSRF defenses identical to §5.6 apply to any network dial the Gateway makes on an A2A path.
- **Origin + hop propagation:** every A2A call carries originating-agent identity (originating release digest + lease id) and a **hop count**. The Gateway validates the incoming header set (an agent cannot claim an origin it has no lease for — the lease is the anchor; a call without a gateway-issued origin context is treated as hop 1 from the caller), enforces `a2a.maxHops` (default 2) and refuses beyond it: `403` `a2a-loop-exceeded`, recorded + evented.
- **Budget attribution:** token spend on every hop is attributed to the **originating agent's budget** — the `attribution` block in §5.5 carries the originating release digest; the per-run budget checked is the origin's, refusing calls that would exceed it (`budget-exceeded` at pre-request, before any downstream provider cost).
- **Payload policy:** A2A message bodies are data, not instructions (the platform trust model); the redaction hook (§7.4) applies to any recorded fragments. Bodies are not stored — only metadata + sizes.

### 5.8 Agent authn: leases, token exchange, JWKS

**Lease model.** A *lease* is the Gateway's record of one deployed release instance's right to call the data path: `(releaseRef, releaseDigest, workspace, project, audiences, status)`. Leases are created lazily on first authenticated refresh and revoked when the `AgentRelease` is deleted/observed terminal (informer watch) — **tokens are invalid on lease removal**. Lease state lives in `gateway.leases`; validation is stateless signature verification + a lease-status check against the per-replica cache (TTL 5 s, write-through on revoke).

**Issued tokens.** Gateway-issued scoped tokens are **≤ 15 minutes**, signed **ES256** with `kid`-rotated keys, **bound to a single agent lease and audience** (`aud: weftplane-gateway:model|mcp|a2a`), and invalid on lease removal. JWKS is published internally at `/.well-known/jwks.json`; keys rotate with 90-day dual-key overlap (mirroring `design-core.md` §7.2).

**Credential delivery (the wiring that makes lease authn work on rendered agents):**

1. **The Operator is the lease refresher.** The kagent and custom-agent adapters render a per-release Secret `wp-gw-lease-{name}` (key `token`). The Operator's agentrelease-controller runs a refresh loop (every 10 min, i.e. well inside the 15-min token TTL): it calls the Gateway `lease.v1` refresh API over `:9443` mTLS as `sa/operator`, vouching for the release it observes; the Gateway verifies the caller's mTLS identity and the CR-observed release digest, mints the scoped token bound to the release's lease, and returns it. The Operator writes it into the Secret (kubelet propagates Secret-backed **volume** mounts to running pods; agents read the token from the mounted file or `apiKeySecret` — env-var injection is not relied upon, since env from Secrets does not refresh). This is the one place the Gateway's credential path touches the Operator — the Operator's egress policy sanctions exactly this control-plane call (§7.5 of `design-operator.md`; the Gateway's `lease.v1` service ships in v1.0.0, and the operator-side refresh loop is specified there to land post-v1.0.0).
2. **kagent path:** `ModelConfig.apiKeySecret`/`apiKeySecretKey` point at `wp-gw-lease-{name}` (kubelet-side resolution, `design-operator.md` §5.3 — the Operator never reads the Secret's contents either; it only writes the token value into it).
3. **Custom-agent path:** the same Secret is mounted as a volume; the container gets `WFP_GATEWAY_TOKEN_FILE=/var/run/wfp/lease/token` (ConfigMap, non-secret) — no secret in env, no inline values.
4. **Determinism carve-out:** lease Secret *values* are runtime-maintained; the digest-set excludes Secrets annotated `weftplane.io/runtime-maintained: "true"` (documented in `design-operator.md`). Only Secrets named `wp-gw-lease-{name}` **written by the Operator's lease-refresh loop** may carry that annotation; the adapter and the workload validation rules reject any rendered child Secret carrying `weftplane.io/runtime-maintained: "true"` from any other source.
5. **Studio / CI / non-rendered callers:** `POST /v1/token/exchange` with a Core-minted service-principal credential (Core's api-token exchange) or a bound Kubernetes service-account token (audience `weftplane-gateway`, validated via TokenReview in T1); the response is a lease-scoped token bound to a lease created for that principal's session (≤ 15 min, same invariants).

**Failure behavior.** Expired/absent lease token → `401` `lease-invalid`. A release whose lease Secret cannot be refreshed (Gateway unreachable > 15 min) degrades to failed model calls with the Operator surfacing a `LeaseRefreshFailed` condition — it does **not** fall back to direct provider calls (fail closed).

### 5.9 Runtime-policy consumption

The runtime-policy contract covers schema versioning, pull semantics, and staleness handling. **The Gateway pulls; Gate streams nothing.**

- **Transport:** Gateway → Gate internal ConnectRPC `:9443` (mTLS `sa/gateway` → `sa/gate`), method `RuntimePolicy.Get(releaseDigest)` returning the compiled document (`design-gate.md` §5.9 shape, extended below). Pull rather than push because (a) enforcement is synchronous and staleness-bounded — a pull with a 30 s cache keeps the hot path off Gate and mirrors the §5.4 budget-staleness bound exactly; (b) push would make Gate→Gateway a new spoke-spoke edge (against the platform's hub-and-spoke rule) and an at-least-once stream with unbounded staleness; (c) pull degrades cleanly — unreachable Gate ⇒ policy stale ⇒ **fail closed**, which is the required posture.
- **Refresh:** per-release TTL 30 s; on `io.weftplane.policy.decided` / `release.reconciled` events the Gateway opportunistically re-pulls affected digests; unknown digest (release not yet admitted) → negative cache TTL 10 s → deny `policy-unavailable`.
- **Schema:** `wfpolicy/v1` = the `design-gate.md` §5.9 document **plus** the fields the Gateway must have to route: `routing` (resolved primary/fallback candidates the policy permits), `telemetry.bodyCapture` (workspace-level opt-in, resolved by Gate from Core workspace settings — single delivery path, no new Core API), and `leaseAudiences`. Additions are **additive and co-owned**; `design-gate.md` §5.9 and this section describe the same JSON.
- **Enforcement posture:** the compiled document is the *only* input to allowlists, budgets, residency, and hop limits (§5.3–5.7). If it is stale > 30 s, every enforcement point fails closed. The Gateway never merges partial policy — a document is used whole or not at all.

### 5.10 Studio run-lease profile (OQ-studio-04 adoption)

The Studio sandbox run needs a lease profile of its own (`design-studio.md` §5.5): one run lease for the sandbox agent, one judge lease for the graders, both minted through the §5.8.5 exchange with a bound `sa/studio` token. This section is the adopted profile; the studio side derives audiences from the allocated runId and never accepts them from a manifest.

**Audience conventions.** Two studio lease audiences are minted **verbatim** on the token (no `weftplane-gateway:` prefix — the aud is the contract):

| Audience | Lease | Minted from |
|---|---|---|
| `wp:sbx:{runId}` | the per-run sandbox lease (the agent presents it for `/v1/infer` and MCP) | the allocated runId — the `sbx-*` sandbox naming; DNS-label-safe charset enforced |
| `wp:studio:{workspace}` | the judge lease (graders, `/v1/infer`) | the run's workspace UUID |

**Scoped issuance.** A caller mints audiences appropriate to its identity class — no principal mints an arbitrary audience string. The studio identity class (`sa/studio`; `WFP_STUDIO_SAS` overrides, same `sa/<name>` / `ns/<ns>/sa/<name>` convention as the refresh allowlist) mints **exactly** the two studio shapes; every other principal mints **exactly** the surface enum (§5.8) and is refused `wp:*` shapes (403 `audience-not-mintable`). Mixing the classes in one request is a 400. Origin attribution is likewise studio-class only (403 `origin-not-allowed`) — runIds and graders are allocated by studio-api, so no other principal can attribute across runs. **TTL is minted server-side** (≤ 15 min, the same ES256/kid-rotated mint as §5.8): client claims are never trusted for lifetime.

**Judge lease and origin attribution.** The exchange request gains an **optional** `origin` object `{runId, graderId}` — wire-backward compatible; absent records nothing. The judge lease (`aud=wp:studio:{workspace}` + origin) draws from the **same per-run budget** as the candidate (§5.5), with attribution carried twice: `wfp:run` / `wfp:grader` token claims, and the lease row's generation. The generation rides the digest slot (`run:{runId}` for the run lease, `run:{runId}/grader:{graderId}` for the judge lease) so the run lease and the judge lease of one run are distinct lease generations — the second exchange never clobbers the first's token slot. A `wp:sbx` audience and a mismatching `origin.runId` is a 400; `graderId` on a run lease is refused (it is judge-lease attribution).

**Budget semantics.** The per-run budget is registered with the Gateway (studio-api registers the clamped caps at provision). Reservation **stays per-call** through the §5.4 engine — the registry gate (closed/unknown refuse) then the optimistic ledger with the run's own scopes. It fails closed honestly: exhaustion returns the §5.4 Denial (`429 budget-exceeded`), the run ends `failed: budget-exhausted` with partial results kept; an unregistered run budget refuses reservation outright (`ErrRunUnknown`) — a budget is never absent and never unlimited. The registry is replica-local by the same posture as the in-memory ledger; the durable counter store swap carries it.

**Registration: `POST /v1/budgets/register`** (8443, live with the lease keyset) — the credential is the authn, mirroring the exchange: a bound studio-class SA token (TokenReview'd for the gateway audience; the same `WFP_STUDIO_SAS` class) in the body, `{"credential", "runId", "tokenCap", "costCapMicros"}`. The **deployment ceiling is the single clamp authority** (`WFP_BUDGET_CEILING_TOKENS` / `WFP_BUDGET_CEILING_COST_MICROS`; zero on a dimension defers to the proposal): the `200` response carries the applied caps `{runId, tokenCap, costCapMicros}`, and the same applied caps re-register idempotently (200 replay). Refusals: `400` for a malformed body, negative caps, a runId outside the studio run-audience grammar, or an applied budget with no token cap (budgets are never unlimited); `401`/`403` for a credential that fails TokenReview or is not the studio class (`studio-class-required`); `409 budget-closed` after teardown — nothing reopens a closed run's spend. The token cap lands in the registry as the run-scoped `run/{runId}` `WindowRun` scope; the cost ceiling rides the same registry entry (never disguised as a token scope). Each attempt costs a TokenReview call, so the route shares the exchange's per-source rate limit.

**Renewal: none.** There is **no refresh endpoint for studio leases** — the `lease.v1` refresh is release-pinned (it verifies a CR-observed `sha256:` digest, which a session lease does not carry) and cannot mint for them. A longer-lived need **re-exchanges**: the short TTL makes orphaned leases self-immolating (§5.5), and re-minting requires a live `sa/studio` credential — the trust anchor, not the lease.

**Revocation at teardown (belt and braces).** The `TeardownComplete` finalizer issues the lease-revocation event; Core acts on it against the 9443 admin surface (mTLS, peer allowlist `sa/core` default, `WFP_ADMIN_ALLOWED_SAS` overrides):

- `POST /v1/leases/revoke` — `{"leaseId"}` and/or `{"audience"}`: revokes by lease UUID and/or by granted-audience match (Core knows the run's `wp:sbx:{runId}` class, not the lease UUIDs). Idempotent; zero rows is a success.
- `POST /v1/budgets/close` — `{"runId"}`: closes the per-run budget (idempotent; a closed budget refuses further reservation — the "budget closed" step of the finalizer sequence).

The ≤15-min TTL would self-immolate the leases anyway; teardown revocation kills the window immediately, and the closed budget ensures a post-teardown re-exchange (which rebinds the lease row, as §6.5 allows) cannot spend.

**Data-path grants and boundary.** Studio leases verify against the resolver like any token, and the grant rule is Gateway-side: the studio audience **is** the grant (§5.10) —

| Lease audience | Granted 8443 surfaces |
|---|---|
| `wp:sbx:{runId}` (run lease) | `/v1/infer` + the MCP proxy |
| `wp:studio:{workspace}` (judge lease) | `/v1/infer` only |

Nothing else is granted: `/v1/a2a`, the provider passthrough, and internal surfaces stay claim-gated on `weftplane-gateway:*` audiences, and an audience that does not classify as a validated studio shape denies (fail-closed — a grant never fires on a raw-name lookalike). The router still enforces the compiled policy per release digest — a studio lease's data-path *enforcement* (model allowlist, residency, per-run scopes on `/v1/infer`) rides the Gate sandbox admission context (OQ-studio-10); until a run's policy resolves, studio-lease calls into policy-gated surfaces fail closed (`policy-unavailable`). The judge lease's workspace attribution is self-contained (the `wp:studio` audience); a run-lease-only exchange derives its workspace from the tenancy source and fails closed (`attribution-unavailable`) until that contract lands.

## 6. Key flows

### 6.1 Proxied model call with failover

```
agent pod            Gateway (:8443)                    Gate (:9443)        Provider(s)
   │ POST /v1/providers/anthropic/… (lease token)         │                    │
   ├──────────────────▶│ 1 verify JWT (JWKS cache) + lease lookup (5 s cache)
   │                   │ 2 policy: wfpolicy/v1 for digest — stale>30 s? ──▶ re-pull
   │                   │    │  (unreachable ⇒ 429 policy-unavailable, fail closed)
   │                   │ 3 rate limit (§7.5) → 4 budget reserve (estimate, §5.4)
   │                   │ 5 shape request (adapter) + resolve provider key (vault)
   │                   │ 6 dial pinned endpoint, timeout policy (§5.2)
   │                   │    ├── ok ─────────────────────────────────────────────▶│
   │                   │    │◀── response (usage block) ─────────────────────────┤
   │                   │ 7 reconcile budget (actual) + meter (usage.v1, §5.5)
   │◀── streamed/passthrough response ────────────┤
   │                   │ 8 emit llm.call span + usage record (post-redaction §7.4)
   │                   │
   │                   │ (6 fails: 429/5xx/timeout → failover)
   │                   │ 6b next eligible candidate: allowlist ∩ residency (policy)?
   │                   │    ├── eligible → repeat 5–7; every attempt metered+charged
   │                   │    └── not eligible → fail closed: 502 provider-unavailable
   │                   │         + request_log row + io.weftplane.gateway.decision event
```

Steps 2–4 are all cache/in-memory operations (§3.4 latency budget). The client's `traceparent` propagates to the provider call; the provider's request id lands in `attempts[].provider_request_id`.

### 6.2 Budget enforcement lifecycle

```
estimate = prompt_est + max_tokens        (tokenizer or BPE+15% margin)
for scope in [release, project, workspace]:        # ordered most-specific first
    if committed[scope] + reserved[scope] + estimate > cap[scope]:
        deny 429 budget-exceeded (details: scope, limit, committed, reserved, resetAt)
    reserved[scope] += estimate                    # in-memory ledger + sync Postgres UPDATE
… provider call(s) …                                # every billed attempt counted (meter == bill)
for scope in scopes:
    committed[scope] += actual; reserved[scope] -= estimate_estimated_share
    (Postgres UPDATE, batched write-behind; crash ⇒ reservation expires ≤ max(2×deadline, 10 min))
```

- The per-run budget is checked once per request chain (A2A: at the origin's chain, §5.7); day/month windows roll on UTC boundaries.
- Cost budgets (optional, workspace/month) enforce on `cost.amount_micros` from §5.5; breach → `cost-exceeded`.
- Budget-unavailable (stale policy/counter > 30 s) → `429` `budget-unavailable`, fail closed, first-denial-per-window evented.
- The reservation is taken **before** any provider dial: a denied call costs nothing at the provider and cannot race past the cap under concurrency (per-release concurrency cap bounds fan-out).

### 6.3 MCP proxy call

```
agent pod                     Gateway MCP module                    Upstream MCP server
   │ POST /v1/mcp/{ws}/{name}/{digest}/tools/call (lease token, MCP JSON-RPC)
   ├────────────────────▶│ 1 lease + policy: mcpEgress.allowlist ∋ (ws,name,digest)?
   │                     │    └── no ⇒ 403 mcp-not-allowed + request_log + event
   │                     │ 2 resolve upstream URL from MCPArtifact (CR informer)
   │                     │ 3 resolve DNS → reject private/link-local/metadata ranges
   │                     │    └── blocked ⇒ dial refused (blocked range) + event
   │                     │ 4 pin validated IP; dial (SNI/Host preserved) with upstream
   │                     │    credentials from vault reader — never sent to the agent
   │                     │ 5 forward JSON-RPC (STREAMABLE_HTTP / SSE pass-through)
   │◀── result ──────────┤◀────────────────────────────────────────────────────┤
   │                     │ 6 tool.call attribution record (redacted, §7.4)
```

DNS is re-resolved per connection (no long-lived pinned IPs), the validated IP is pinned **for that connection**, and resolution yielding any blocked address is refused wholesale (the platform-wide per-delivery pattern).

### 6.4 A2A call with loop guard

```
agent A (hop 1)               Gateway A2A endpoint                  Peer agent B
   │ POST /v1/a2a/… (lease_A, origin ctx {originDigest_A, hops=1})
   ├───────────────────▶│ 1 peer allowlist (compiled policy, default deny)
   │                    │ 2 hop check: hops+1 ≤ a2a.maxHops (default 2)?
   │                    │    └── exceeded ⇒ 403 a2a-loop-exceeded + event
   │                    │ 3 budget: origin A's per-run budget reserve (estimate)
   │                    │    └── exceeded ⇒ 429 budget-exceeded (origin scope)
   │                    │ 4 SSRF checks (§5.6) → dial B (B is itself served via its
   │                    │    own Gateway path when B is a rendered agent)
   │◀── response ───────┤◀────────────────────────────────────────────────────┤
   │                    │ 5 meter: attribution carries originDigest_A
```

The Gateway rewrites/validates origin context on every hop: a hop-n context must present a lease whose origin matches the carried origin, so an agent cannot launder a fresh origin to escape the loop guard or the origin's budget.

### 6.5 Lease lifecycle

1. **Create:** Operator refresh loop calls `lease.v1.refresh(releaseRef, digest)` (mTLS `sa/operator`); the Gateway verifies the caller, cross-checks the `AgentRelease` informer (exists, non-terminal, digest match), creates/updates the lease, returns a fresh ≤ 15-min ES256 token bound to `(lease, audience)`.
2. **Use:** agent presents the token on `:8443`; the Gateway verifies signature + `kid` + audience + lease status (5 s cache).
3. **Revoke:** `AgentRelease` deleted/terminal (informer) → lease `status=revoked` immediately; all outstanding tokens invalid on next check (≤ 5 s). Workspace deletion revokes all workspace leases via the same watch. Manual revoke is available to platform admins via the internal API and is audited.
4. **Expire:** leases with no refresh for 24 h are expired by a sweep; re-deployment re-creates them.

### 6.6 Metering emission

```
provider response / MCP result / A2A result
        │
        ▼
  redaction hook  ── strip Authorization material, provider keys, lease secrets;
        │             drop prompt/response/tool-arg bodies unless policy
        │             telemetry.bodyCapture=true (workspace opt-in, from wfpolicy);
        │             scrub known secret patterns from any captured fragment
        ▼
  ┌─ OTel: llm.call / tool.call span (Lens attribute names) ──▶ platform OTel pipeline
  └─ usage.v1 record ──▶ gateway.usage_outbox ──▶ Lens ingest API (batched)
```

The hook is the **single emission chokepoint** — no module may construct spans or records without it (the Gateway enforces at emission; Lens owns storage-side redaction/retention, cross-ref `design-lens.md`).

## 7. Security considerations

### 7.1 Identity and authentication matrix (deny-by-default)

An action with no matching allow rule is denied. Surface-by-surface:

| Caller | Surface | Credential | Allowed | No-match behavior |
|---|---|---|---|---|
| Agent (rendered) | `:8443` | Lease-scoped token (§5.8) | Model/MCP/A2A endpoints per lease audience + compiled policy | `401 lease-invalid`; no policy ⇒ `429 policy-unavailable` (fail closed) |
| Studio / CI | `:8443` | Core service-principal credential or bound SA token → exchange | `/v1/infer`, exchange | `401` |
| Operator (lease refresher) | `:9443` mTLS | `sa/operator` | `lease.v1` for releases it observes | Refused (identity allowlist) |
| Gate | `:9443` mTLS | `sa/gate` | `runtimepolicy.v1` **served by Gate** (Gateway is the client here) | n/a |
| Core (event hub) | `:9443` mTLS | `sa/core` | Accept `io.weftplane.gateway.decision` deliveries | Refused |
| Lens ingest | egress | mTLS `sa/gateway` → Lens API | usage batches | n/a |
| Anything else | any | — | **Nothing** | Denied + `request_log` row |

The Gateway never decodes end-user tokens and never receives Core's forwarded principal context — the data path is principal-free by design: the lease is the principal.

### 7.2 Provider-key custody and per-workspace vaulting

**Why Kubernetes Secrets.** The platform rule — provider keys in Kubernetes Secrets (or ESO to Vault/ASM/KeyVault), referenced by `secretKeyRef`, **Gateway the only reader** — is load-bearing here twice: (a) on the proxied path the Gateway must dial providers, so it must hold the keys; (b) CEL validation already forbids secrets in CRs/bundles, so there is no alternative custody channel. The Secret API gives kubelet-resolved injection, audit via K8s RBAC, and the ESO escape hatch to enterprise vaults without new platform machinery.

**Vaulting layout:**

- Provider keys and MCP upstream credentials live in the **management cluster**, namespace `weftplane-keys` (T1) or an external vault via ESO (T2/T3). One Secret per (workspace, provider) — `wp-{workspace}-{provider}` — plus workspace-labeled MCP credential Secrets (`wp-{workspace}-mcp-{name}`).
- Every Gateway-read Secret is labeled `weftplane.io/gateway-credential: "true"` and `weftplane.io/workspace-id: {id}`. Kubernetes RBAC cannot filter by label: the Gateway's RBAC grant (§7.6) is **namespace-scoped** — `get secrets` in `weftplane-keys` for `sa/gateway` (plus the platform-admins who provision keys) — and the label selector is an **application-layer invariant in the vault reader** (requests resolve only label-matching Secrets; a match failure is denied and logged). A mislabeled Secret in the namespace is therefore readable by `sa/gateway` at the RBAC layer. Compensating namespace hygiene: a **ValidatingAdmissionPolicy** on `weftplane-keys` requires `weftplane.io/gateway-credential` + `weftplane.io/workspace-id` on every Secret created there — an unlabeled Secret cannot be created.
- Keys are rotated by the deployer (or ESO rotation); the Gateway caches plaintext in memory for ≤ 5 minutes and never logs, emits, or persists key material (the redaction hook strips `Authorization`/`x-api-key` class headers from any recorded fragment, §7.4).
- Per-workspace vaulting is enforced by the labeling + the per-workspace resolution path; there is no cross-workspace key lookup (deny-by-default).

**Direct path custody.** `routing: direct` moves the key into a workload-cluster Secret resolved kubelet-side (`design-operator.md` §5.3). The platform components still never read it; the trade-off (key on the agent path, no pre-request budget enforcement) is documented at §3.3 and Gate-pack-deniable.

### 7.3 Egress enforcement and SSRF

Every rendered agent path must end with **default-deny egress enforced by exactly one named component**. The split is **per traffic class**, with exactly one named enforcer per class, by where the destination lives — because in T2 the management-plane Gateway cannot reach workload-cluster Services, and in-cluster MCP servers must therefore be agent→server *inside* the cluster:

| Traffic class | kagent path — named enforcer | custom-agent path — named enforcer |
|---|---|---|
| Model (provider) egress | **the Gateway** — `ModelConfig` per-provider `baseUrl` → Gateway; lease token via `apiKeySecret` (§5.8) | **the Gateway** — same pointing + `WFP_GATEWAY_TOKEN_FILE` |
| MCP — `remote`/`stdio` descriptor (referenced only) | **the Gateway** — `RemoteMCPServer.url` → `/v1/mcp/…` proxy; allowlist + SSRF at the proxy | **the Gateway** — same endpoint |
| MCP — `image` source (in-cluster Service) | **kagent `EgressPolicy`** via `Agent.egressPolicyRefs[]` | **the Operator's rendered NetworkPolicy** |
| A2A | **the Gateway** (§5.7) | **the Gateway** |
| Telemetry (OTel) + control stream | Fleet/Core egress policies — out of Gateway scope | same |

**Rendered resources (concrete, kagent path):**

1. The adapter renders **one `EgressPolicy` per release** (`wp-egress-{release}`): default-deny with allowlist entries generated from the release's *resolved* destinations — the Gateway Service FQDN, cluster DNS (`kube-dns`), each in-cluster MCP Service DNS name+port from the release's compiled `mcpEgress.allowlist` (in-cluster entries), and — only for `mode: direct` — the provider API hosts. The `EgressPolicy` is referenced from the rendered `Agent.egressPolicyRefs[]` (kagent `v1alpha3`; see §11).
2. The adapter renders the `Agent` with all three traffic redirections of the table above, so no egress class is left to kagent defaults.
3. The adapter renders **one NetworkPolicy per release namespace** (`wp-agent-egress-{name}`): egress default-deny, allowing only DNS + the Gateway Service + the same in-cluster MCP destinations. This is the L3/L4 container; for in-cluster MCP the *named* enforcing component remains the kagent `EgressPolicy` (same source allowlist — the NetworkPolicy is the network-layer expression of the identical allowlist, not a second decision-maker). If the kagent pin check shows `EgressPolicy` renders its own NetworkPolicies, the adapter's NetworkPolicy shrinks to DNS+Gateway only to preserve single-enforcement.

**Rendered resources (custom-agent path):** the Operator renders the same NetworkPolicy and the redirections; there is no `EgressPolicy` CR — the Operator-rendered NetworkPolicy is the named enforcer for in-cluster MCP on this path.

**Justification.** Pointing rendered traffic at Gateway endpoints plus a default-deny network container is the only arrangement that (a) satisfies default-deny egress for *model* traffic too — not just MCP — which kagent's EgressPolicy alone would not, since provider keys must not reach runtimes and budgets must be pre-request-enforced; (b) keeps in-cluster MCP latency off the management plane (T2 hairpin would violate the 25 ms SLO by construction); (c) yields one decision-maker per class from a single source of truth (the compiled policy) — the adapter is a renderer, never a decider.

**SSRF controls (all Gateway dials):** blocked ranges per the platform-wide set (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16` incl. `169.254.169.254`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`); resolution producing any blocked address is refused; the validated IP is pinned per connection; `https`-only for non-in-cluster upstreams. A prompt-injected agent cannot pivot the Gateway at internal networks: destinations are allowlist entries, never agent-supplied strings.

### 7.4 Telemetry redaction at emission

Lens owns the redaction/retention *spec*; the Gateway owns *emission* enforcement. The Gateway's redaction hook (§6.6) is the only emission path (module-internal convention, enforced by code review + a test that fails if any emitter bypasses the hook):

- **Never recorded, unconditionally:** `Authorization`/`x-api-key`/`api-key` headers (inbound or outbound), provider API keys, lease tokens, MCP upstream credentials, workspace Secrets content.
- **Bodies (prompts, completions, tool args/results, A2A payloads):** not recorded by default. Recorded only when the release's compiled policy carries `telemetry.bodyCapture: true` (workspace-level opt-in resolved by Gate from Core workspace settings, §5.9) — and then scrubbed through pattern redaction (key-shaped strings, connection strings) and subject to per-workspace retention limits **owned by Lens** (`design-lens.md` is the storage-side defense — the producer/consumer split).
- **What always flows to Lens (metadata only):** the §5.5 attribute set — identity/attribution, token counts, cost basis, provider/model, statuses, latencies. This is sufficient for the attribution-accuracy requirement (5%) with zero body exposure.
- Provider error bodies are never proxied raw to clients (§5.2) nor recorded — a sanitized summary only; provider error text can embed prompt fragments.

### 7.5 Rate limiting

Quotas are component-specific (Core owns REST/CLI edge limits; the two are independent buckets). Gateway limits, enforced per-replica with conservative global defaults (per-pod pattern), returning RFC 9457 `429` + `Retry-After`:

| Bucket | Default | Scope |
|---|---|---|
| Model inference requests | 600 req/min per workspace; 120 req/min per release | `:8443` model surface |
| Model tokens | 400k tokens/min per workspace (sum of estimates) | pre-request |
| Concurrent in-flight provider calls | 10 per release (policy-overridable); 200 per workspace | §5.4 |
| MCP proxy | 300 req/min per workspace; 60 req/min per release | `:8443` MCP surface |
| A2A | 120 req/min per workspace; hop-weighted (each hop counts 1) | `:8443` A2A surface |
| Token exchange | 30 req/min per caller identity | §5.8 |

Provider-side rate limits are a separate axis: the Gateway honors provider `retry-after`/quota headers, feeds adapter circuit breakers, and propagates a *provider-caused* `429` distinctly (`provider-unavailable` class) so operators can tell platform limits from provider limits. Excess → `429` `rate-limited` with bucket id; sustained offenders are recorded in `request_log` and surfaced via metrics. Chart values expose every default; no code-path constants.

### 7.6 RBAC

The Gateway's ServiceAccount is `sa/gateway` (SPIFFE `spiffe://weftplane/ns/weftplane/sa/gateway` — identity class documented in `design-core.md` §7.6). Deny-by-default; only:

| Resource | Verbs | Why |
|---|---|---|
| `agents.weftplane.io` `agentreleases`, `agentdefinitions`, `mpcartifacts` (namespaced, all) | get, list, watch | policy/lease cross-check, MCP upstream resolution (§5.6) — **read-only informer** |
| Secrets in `weftplane-keys` | get | provider keys + MCP upstream creds; grant is namespace-scoped — label matching is an application-layer invariant in the vault reader + a `weftplane-keys` ValidatingAdmissionPolicy (§7.2) |
| Events/leases — `gateway` schema via its own DB role | SQL DML on `gateway` only | single-writer per schema |

No secret *create/update/patch*, no CR writes, no cross-schema DB writes, no workload-cluster access of any kind. Platform admins manage key Secrets through their existing Kubernetes RBAC; workspace members never need `weftplane-keys` access (provisioning is a platform-admin or ESO concern — documented in the platform chart documentation).

### 7.7 NetworkPolicy

Default-deny both directions in `weftplane-system`; explicit allows:

| Direction | Source → Destination | Port | Notes |
|---|---|---|---|
| Ingress | agent pods (T1: `wp-*` namespaces; T2: ingress controller) → gateway | 8443 | token-auth listener |
| Ingress | `operator` (workload/management) → gateway | 9443 | lease refresh, mTLS `sa/operator` — the only inbound dial on :9443 (events delivery is a Gateway→Core push and Gate↔Gateway policy pull is gateway→gate, both listed egress) |
| Egress | gateway → `gate:9443` | 9443 | runtime-policy pull (§5.9) |
| Egress | gateway → `core:9443` | 9443 | decision events |
| Egress | gateway → `lens-ingest:443` | 443 | usage batches (§5.5) |
| Egress | gateway → `postgres:5432` | 5432 | `gateway` schema |
| Egress | gateway → provider APIs | 443 | per-adapter egress (configurable allowlist in chart values; air-gapped installs mirror these endpoints) |
| Egress | gateway → DNS | 53/853 | with rebinding defenses at the application layer (§5.6) |

In agent namespaces (rendered by the adapter, both paths): agent pods → DNS + Gateway Service + in-cluster MCP allowlist destinations (§7.3). Nothing else.

### 7.8 Threat-model pointers

| Threat | Vector | Defense (owner) |
|---|---|---|
| Gateway as internal-network pivot | Prompt-injected agent steers MCP/A2A/model dials at RFC1918/metadata | Allowlist-only destinations + range blocks + IP pinning (§7.3) — Gateway |
| Budget bypass via direct routing | Operator sets `routing: direct` to escape caps | Gate packs deny `direct` where budgets are mandatory; lease records mode; metering labels the gap (§5.3) — Gate + Gateway |
| Provider-key exfiltration via telemetry | Keys leak into spans/logs | Redaction hook chokepoint + body-capture opt-in (§7.4) — Gateway (emission), Lens (storage) |
| Lease theft | Scoped token copied off a pod | ≤ 15-min TTL, audience-bound, lease-revocable, TLS-only surface; keychain-less pods read from volume mounts (§5.8) — Gateway |
| Denial-of-wallet | Agent loops calls to burn budget | Per-run/day caps + concurrency cap + reservation model (§5.4) — Gateway |
| SSRF via provider base-URL config | Admin-supplied `baseUrl` pointing inward | Provider endpoints come from adapters (compiled), not user config; custom base URLs only via chart values (admin-gated) + §5.6 range checks — Gateway |
| A2A laundering | Deep chains hide origin or exceed budgets | Origin context validated against leases; hop guard; origin-scope budget (§5.7) — Gateway |
| A2A laundering (strip) | Intermediary drops origin context, resets the chain to hop 1 | Accepted residual: each hop is still origin-budgeted (the stripper's own) and rate-limited; post-GA mitigation is Gateway-signed origin receipts presented on onward calls (§11) — Gateway |

## 8. Testing strategy

| # | Suite | Validates | Method |
|---|---|---|---|
| 1 | Provider adapter contract tests (per adapter, recorded fixtures) | request shaping, usage parsing (incl. streaming final-chunk), error mapping, cost basis | fixture replay against recorded provider responses; no live calls in CI |
| 2 | Failover chaos drill | breaker/failover under `429`/`5xx`/timeout injection; policy-constrained refusals fail closed with events | harness with fault-injected fake providers |
| 3 | Budget boundary tests | reservation→reconcile arithmetic; exceeded at exactly cap; stale-policy fail-closed at 30 s; crash recovery of expired reservations | unit + integration with controllable clock |
| 4 | Attribution accuracy test | gateway-metered spend within 5% of provider-reported usage, incl. retries and streaming | replay corpus + a live-call weekly job against real provider accounts (allowlisted CI runners only) |
| 5 | MCP proxy + SSRF tests | allowlist default-deny; every blocked range; DNS-rebinding simulation (resolver returns blocked IP after validation); IP pinning holds | unit + e2e with a DNS-faking test server |
| 6 | Egress-deny drill | rendered agent attempts metadata/RFC1918/in-cluster-non-allowlisted targets → denied at NetworkPolicy/EgressPolicy/Gateway as per §7.3 matrix; every denial leaves a trace | kind-based drill with a prompt-injection-style malicious agent |
| 7 | Redaction tests | hook strips key/header material; body capture off by default; opt-in path scrubbed | golden fixtures; emitter-bypass guard test |
| 8 | Lease/token tests | token invariants: 15-min expiry, `kid` rotation overlap, audience binding, revocation ≤ 5 s after lease removal | unit + kind e2e |
| 9 | Contract tests | OpenAPI schema for `:8443`, ConnectRPC schemas for `:9443`, usage.v1 JSON schema | generated conformance package consumed by Studio/Lens/Gate CI |
| 10 | Load/SLO harness | p99 proxy overhead < 25 ms warm; streaming throughput; flush backlog under load | CI performance suite (post-v1.0.0 formalization) |

## 9. Deployment and operations

- **Image/runtime:** `ghcr.io/weftplane/weftplane-gateway` (Go 1.27), multi-arch, cosign-signed, SBOM-attested. Ports `8443` (agent TLS), `9443` (internal mTLS), `8081` (ops). Resources baseline: requests 500 m/512 Mi, limits 2 CPU/1 Gi (proxy-heavy); HPA on CPU + in-flight streams; PDB `minAvailable: 1`.
- **Topologies:** T0/T1 — in `weftplane-system`, agent traffic in-cluster. T2/T3 — agent-facing `8443` published via TCP/TLS-passthrough ingress; provider egress may route through an enterprise proxy (configurable per adapter; air-gapped installs use mirrored/private endpoints only).
- **Config/feature flags (chart values):** provider enablement + per-provider keys/vault refs; per-workspace default budget override source (read via Gate — the value itself stays Core-owned); price-table source; rate-limit defaults; body-capture default (off); provider base-URL overrides (admin-gated, §7.8). Runtime feature flags via the platform `FeatureFlag` ConfigMap: `gateway.mcpProxy`, `gateway.a2a` (default on), `gateway.directPath` (default on, Gate-pack-deniable).
- **Ops endpoints:** `/healthz`, `/readyz` (readiness includes policy-pull + DB + at-least-one-adapter-initialized), `/metrics` — proxy latency histograms (p99 SLO), budget denials by scope, usage-flush backlog, breaker states, per-class deny counters (SSRF blocks are a paged alert).
- **Runbooks:** breaker open on a provider (failover ordering check); usage flush backlog (Lens ingest health); lease-refresh failures (Operator↔Gateway connectivity); price-table staleness alert (cost basis drift).

## 10. Risks

| # | Risk | P | Impact | Mitigation |
|---|---|---|---|---|
| 1 | Provider API/protocol churn breaks adapters | High | Routing outage per provider | Wire-format version pinning per release; recorded-fixture contract tests (§8); adapters isolated behind one interface; failover masks single-provider breakage |
| 2 | Metering drift vs provider invoices | Med | Trust in cost data | Meter == bill (§5.4); provider-reported usage only; price-table versioning; weekly live reconciliation job (§8) |
| 3 | Reservation model races under extreme concurrency | Med | Budget overshoot | Per-release concurrency cap; Postgres as truth; expired-hold sweep; overshoot bounded by (concurrency × estimate margin) and alarmed |
| 4 | kagent `EgressPolicy` schema insufficient for DNS+Gateway+MCP allowlist | Med | §7.3 rework for kagent path | Verify the schema at the kagent release pin; fallback: adapter-rendered NetworkPolicy only (already specified in §7.3 step 3) |
| 5 | Lease refresh outage strands agents (Operator↔Gateway down) | Low | Model calls fail | 15-min token TTL > 10-min refresh cadence gives >1 missed cycle of slack; alerts on `LeaseRefreshFailed`; no fail-open fallback (deliberate) |
| 6 | Hot-path latency SLO breached by policy/budget regressions | Med | 25 ms p99 miss | Latency budget decomposition (§3.4) enforced by CI perf suite; write-behind everywhere off the request path |
| 7 | A2A spec churn | Med | Endpoint rework | Version pin + translation layer; hop/origin semantics are ours, transport is theirs |

## 11. Open questions

| # | Question | Owner | Target |
|---|---|---|---|
| 1 | kagent `EgressPolicy` (`api.kagent.dev/v1alpha3`) exact spec fields: can it express default-deny + DNS + Gateway Service + in-cluster MCP host:port entries? Verified at the kagent release pin. Fallback per §7.3 step 3 if insufficient. | Operator + Gateway owners | kagent release pin |
| 2 | Price-table source of truth and update channel: bundled YAML + admin `ConfigMap` is the default; does Console get a price-table editor post-v1.0.0, and does Lens need write access for invoice reconciliation? | Gateway owners | next minor |
| 3 | MCP protocol + A2A protocol version pins (upstream churn): pin exact versions at each release; the translation layer absorbs minors. | Gateway owners | next minor |
| 4 | stdio MCP subprocess sandboxing (operator references stdio servers but does not deploy them): is a sandboxed subprocess runner in scope for the custom-agent adapter post-GA, or documented-out? | Operator + Gateway owners | post-v1.0.0 |
| 5 | Post-first-token streaming failover: token-level resume across providers is a research problem; v1.0.0 fails visibly after first token. Revisit with provider-side replay APIs post-GA. | Gateway owners | post-v1.0.0 |
| 6 | ESO→Vault/ASM/KeyVault per-workspace path templates and rotation policy (§7.2): shape the values schema when the first enterprise install lands. | Gateway owners + platform chart | first enterprise install |
| 7 | Mechanism by which a GitOps-authored AgentRelease converges from initial `routing: direct` to gateway mode once the Operator delivers `wp-gw-lease-{name}` (re-render on lease-secret existence, or lease-secret provisioning ordered before child render). Until resolved, Gate packs SHOULD deny `direct` for workspaces with mandatory budgets. | Operator + Gateway owners | next minor |

## 12. Design decisions

| Decision | Rationale | Alternatives |
|---|---|---|
| **Gateway-proxied model routing is the default for all rendered agents**; `routing: direct` is an explicit per-release opt-out (Gate-pack-deniable; GitOps fallback default). | Makes budget pre-request enforcement, metering (5% attribution), default-deny egress, and provider-key custody hold by construction; [design-platform.md](https://github.com/weftplane/weftplane/blob/main/docs/design-platform.md) §6.2.3 names the Gateway as the data path | Direct-by-default (rejected: no budget enforcement, keys on agent path, metering gap) |
| **Egress enforcement per traffic class with exactly one named enforcer**: the Gateway for proxied classes; kagent `EgressPolicy` for in-cluster MCP (kagent path); Operator-rendered NetworkPolicy for in-cluster MCP (custom path). | T2 topology forces in-cluster MCP to stay in-cluster (the Gateway can't reach workload Services); each class gets exactly one decider from one source of truth (compiled policy) | All-egress-via-Gateway (rejected: T2 hairpin + SLO + unreachable Services); kagent-EgressPolicy-for-everything (rejected: no model-traffic enforcement, keys would reach runtimes) |
| **Lease-based agent authn**: per-release lease + ≤ 15-min ES256 scoped tokens, delivered via the Operator-refreshed `wp-gw-lease-{name}` Secret mounted as a volume / `apiKeySecret`. | Satisfies the token invariants with cited machinery (kubelet Secret volume propagation); revocation is lease-removal; no secrets in env or CRs | Token-refresher sidecars (rejected: no cited pod-spec hook on kagent workers); raw provider keys as API keys (rejected: custody rule) |
| **Meter == bill**: every provider-billed attempt is metered and budget-charged, from provider-reported usage; local estimates only as flagged fallback. | The attribution-accuracy requirement compares against provider-reported usage; retries and streaming partials must not be free | Bill-final-attempt-only (rejected: diverges from provider invoice) |
| Budgets: pre-request reservation (estimate) + post-response reconcile (actual); `429` `budget-exceeded` with scope details; fail-closed at 30 s staleness; workspace default never unlimited. | Two-point enforcement bounds overshoot to (concurrency × margin) while keeping the hot path in-memory | Post-hoc-only enforcement (rejected: overspend already incurred) |
| Failover is policy-constrained (allowlist ∩ residency), fails closed with recorded decision; streaming failover only pre-first-token. | Policy-constrained fallback is a platform requirement; post-first-token resume is unsound (§11) | Unconstrained fallback (rejected: policy violation) |
| Runtime policy is **pulled** from Gate (`wfpolicy/v1`, 30 s max staleness, event-driven refresh, fail-closed). | Synchronous enforcement with bounded staleness; no new spoke-spoke edge; unreachable Gate degrades to deny | Gate→Gateway push (rejected: unbounded staleness, new edge) |
| Data-path rate limits owned here; per-replica sliding windows with conservative defaults; RFC 9457 `429` + `Retry-After`. | Component-specific quota split; the per-pod pattern needs no shared store | Postgres/Redis-backed global counters (rejected: hot-path latency, new infra) |
| Redaction hook is the single emission chokepoint: bodies off by default, workspace opt-in via compiled policy flag, credentials never recorded. | Producer-side enforcement is the Gateway's obligation; opt-in rides the policy document (no new Core API) | Per-module redaction (rejected: bypass-prone) |
| A2A: peer allowlist (default deny), lease-anchored origin validation, `maxHops` default 2, origin-scope budget attribution. | Lease anchoring prevents origin laundering | Self-reported origin headers (rejected: spoofable) |
| One platform-wide blocked-range set on every Gateway dial: blocked ranges, wholesale refusal on mixed resolutions, per-connection IP pinning. | One range-set platform-wide; testable once | Per-surface variations (rejected: drift) |
| Durable state in a `gateway` Postgres schema with its own DB role; telemetry leaves **only** via the Lens ingest API — ClickHouse is never written directly. | Single-writer per schema; Lens owns its store | Shared schema / direct ClickHouse writes (rejected: single-writer violations) |
