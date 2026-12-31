# weftplane-gateway

[![CI](https://github.com/weftplane/weftplane-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/weftplane/weftplane-gateway/actions/workflows/ci.yml)
[![Release](https://github.com/weftplane/weftplane-gateway/actions/workflows/release.yml/badge.svg)](https://github.com/weftplane/weftplane-gateway/actions/workflows/release.yml)
[![License](https://img.shields.io/github/license/weftplane/weftplane-gateway)](LICENSE)

The agent data path of the [Weftplane](https://github.com/weftplane/weftplane)
platform: lease-authenticated model routing across providers, policy-gated
MCP and A2A proxying, token budgets with Postgres-backed durable counters
(plus a per-run cost-cap registry), and a redacted usage.v1 attribution feed
for Lens.

**Docs:** [Design](docs/design-gateway.md) ·
[API (OpenAPI)](api/openapi.yaml) ·
[Helm chart and values](chart/README.md) ·
[Changelog](CHANGELOG.md)

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## Install (pinned chart)

```sh
helm install weftplane-gateway oci://ghcr.io/weftplane/weftplane-gateway --version 1.0.3
```

The chart defaults to image tag `v1.0.3` (chart `appVersion`) and
`replicaCount: 2` with an `autoscaling/v2` HPA (CPU target 70%, 2–10 replicas).
Pin an exact image digest with `image.digest` (`sha256:<64 lowercase hex>`,
rendered as `repository@digest`; a malformed digest fails the render).
The NetworkPolicy is fail-closed by default: `providerEgress` is empty
(no provider `:443` rule) until set together with `providerEgressCIDRs` or
the explicit `providerEgressAllowAny: true` opt-in, and
`networkPolicy.apiserverPodPorts` / `apiserverPodCIDRs` default to `[]` (no
rule). All chart CIDR inputs are strictly validated as IPv4 (`a.b.c.d/0..32`)
or IPv6 (hex-group CIDR, no whitespace/zone); catch-all entries (prefix
length 0, e.g. `0.0.0.0/0`, `::/0`) fail the render unless the matching
boolean opt-in is true — `networkPolicy.apiserverAllowAny` for
`apiServerCIDR`/`apiserverPodCIDRs`, `providerEgressAllowAny` for
`providerEgressCIDRs` — and neither opt-in emits a rule for an empty list.
See [chart/README.md](chart/README.md) for the required TLS/lease-key
values and the full values reference.

The `ghcr.io/weftplane/weftplane-gateway` image and the `weftplane-gateway` OCI
chart are keyless cosign-signed. Images carry SPDX JSON SBOM and SLSA-lite
provenance attestations (verified in-workflow), and each release creates a
GitHub release with the chart package attached; both come from the shared
`component-release.yml` workflow in `weftplane/weftplane`, which requires a
successful `ci.yml` push run on `main` for the tagged commit before publishing.

## Capabilities

- **Provider adapters** (`internal/adapter`) — Anthropic, OpenAI, and Azure
  OpenAI behind one `ProviderAdapter` interface: request shaping, streaming
  usage extraction, provider-specific cost bases, and neutral cross-shape
  translation for failover.
- **Routing** (`internal/router`) — resolved `wfrouting/v1` candidates,
  policy-constrained failover, retry/timeout budgets, per-(provider, region)
  circuit breakers, and streaming failover only before the first token. The
  `Gateway` pseudo-provider maps to an upstream by model family
  (`claude` → Anthropic, `gpt` → OpenAI); unmapped families refuse the
  candidate.
- **Policy cache** (`internal/policy`) — `wfpolicy/v1` pull with a 30 s
  staleness bound and negative caching; stale or missing policy fails closed
  (`policy-unavailable`).
- **Budgets** (`internal/budget`) — reservation/reconcile across
  release/project/workspace scopes, fail-closed staleness, and reservation
  expiry sweep. With Postgres (`WFP_PG_HOST`), counters
  persist durably in `gateway.budget_counters`: cold and stale counters load
  durable truth (load failure fails closed), reserve/reconcile/release write
  through, and the expired-hold sweep runs at startup and hourly from outbox
  maintenance. Without Postgres, budget state is in-memory only. A per-run
  budget registry serves studio runs (`POST /v1/budgets/register`, clamped by
  the deployment ceiling); unknown or closed runs fail closed. Budget counters
  (accepted reservations, degraded reservations, denials by reason, durable
  persist errors) are exported on `/metrics`.
- **MCP proxy** (`internal/mcp`) — wired into the agent server behind
  `WFP_FEATURE_MCP_PROXY` (default on; `false` answers 501). The route is
  pinned from the compiled policy's `mcpEgress` allowlist (default deny) with
  per-tool allowlists, SSRF range checks with wholesale refusal of
  mixed-resolution answers and per-connection IP pinning, and https-only
  non-in-cluster upstreams. Upstream credentials resolve from the vault
  reader; an explicitly absent credential leaves the upstream
  unauthenticated, while other resolution failures fail closed with 502
  `mcp-unavailable` before dialing.
- **A2A endpoint** (`internal/a2a`) — wired behind `WFP_FEATURE_A2A` (default
  on; `false` answers 501). Default-deny peer allowlist from compiled policy
  plus the static `WFP_A2A_PEERS` registry (`a2aPeers` chart value) that
  resolves an allowlisted `(workspace, release, digest)` peer to its
  `/v1/a2a` endpoint (an empty or `/` path is normalized to `/v1/a2a`);
  unlisted or unconfigured peers fail closed with 403 `a2a-peer-not-allowed`.
  Lease-anchored validation uses a signed origin context
  (`X-WFP-Origin-Context`, ES256 `wfp-origin+jwt`, 2 min TTL), origin headers
  (`X-WFP-Origin-Digest`/`-Lease`), and hop guard (`X-WFP-Hops`, `maxHops`
  default 2); outbound hops forward the origin lease bearer token in
  `Authorization`, the target peer identity headers
  (`X-WFP-Peer-Workspace`/`-Release`/`-Digest`, re-resolved by each
  receiving Gateway against its own registry), and a freshly minted context
  so peers sharing the platform keyset and lease registry can validate the
  chain. Missing origin signer/verifier fails closed with 503
  `origin-context-unavailable`, policy pull failures map to 429
  `policy-unavailable`, and spend is attributed to the origin budget.
- **Metering** (`internal/metering`) — the `usage.v1` attribute set behind a
  single redaction-hook chokepoint, with batched write-behind emission and a
  durable Postgres outbox (`internal/outbox`) supporting `/v1/infer`
  idempotency dedup and retention sweeps.
- **Leases, exchange, and admin** (`internal/lease`, `internal/exchange`,
  `internal/leaseapi`, `internal/leaseadmin`) — ES256 lease-scoped tokens
  (≤15 min, dual-key rotation), JWKS publication, `POST /v1/token/exchange`
  (TokenReview-backed service-account credentials; per-surface
  `model`/`mcp`/`a2a` audiences and studio classes `wp:sbx:{runId}` /
  `wp:studio:{workspace}` with optional origin attribution), the
  `lease.v1.Refresh` mTLS ConnectRPC service on :9443, and the Core-mediated
  teardown routes `POST /v1/leases/revoke` and `POST /v1/budgets/close` on
  :9443. An AgentRelease digest watcher (`internal/releases`) drives
  revocation.
- **HTTP surface** (`internal/server`) — deny-by-default lease authn,
  RFC 9457 problem+json, and `X-Request-Id`/`traceparent` propagation.
  Agent routes include `/v1/infer`, provider passthrough
  `/v1/providers/{provider}/{path}`, MCP proxy
  `/v1/mcp/{workspace}/{name}/{digest}/{mcpPath}`, `/v1/a2a`,
  `/v1/leases/self`, `/v1/token/exchange`, `/v1/budgets/register`, and
  `/.well-known/jwks.json`.

## Documentation

- [docs/design-gateway.md](docs/design-gateway.md) — component design
- [api/openapi.yaml](api/openapi.yaml) — the agent-facing HTTP surface
- [api/schemas/usage-v1.json](api/schemas/usage-v1.json) — the Lens
  ingestion contract (producer side)
- [CHANGELOG.md](CHANGELOG.md) — release history
- [chart/README.md](chart/README.md) — Helm chart values

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

Ports: `8443` = agent token-auth listener (TLS via
`WFP_AGENT_TLS_CERT` and `WFP_AGENT_TLS_KEY`; plaintext with a warning when
unset), `9443` = internal mTLS listener (`WFP_INTERNAL_TLS_CERT`,
`WFP_INTERNAL_TLS_KEY`, `WFP_INTERNAL_CLIENT_CA`) serving lease refresh and
teardown admin routes (started when lease keys are configured), `8081` = ops
(`/healthz`, `/readyz`, `/metrics`; `PORT` overrides). Provider keys resolve
from `WFP_PROVIDER_KEY_*` env vars (for example
`WFP_PROVIDER_KEY_ANTHROPIC`, `WFP_PROVIDER_KEY_OPENAI`,
`WFP_PROVIDER_KEY_AZURE_OPENAI`); the labeled-Secret reader in
`weftplane-keys` is a design target, not yet wired in `main.go`. Durable
state requires Postgres (`WFP_PG_HOST`/`_PORT`/`_DATABASE`/`_USER`/`_PASSWORD`):
the `gateway` schema carries leases, the usage outbox, idempotency keys, and
budget counters; without it metering and budgets run in-memory and leases are
unavailable (lease keys refuse to start).
Lease keys load from `WFP_LEASE_KEY_CURRENT` (and `WFP_LEASE_KEY_PREVIOUS`
during rotation) with `WFP_CLUSTER_NAME` and `WFP_INTERNAL_ALLOWED_SAS`.
Feature flags come from `WFP_FEATURE_MCP_PROXY`, `WFP_FEATURE_A2A`, and
`WFP_FEATURE_DIRECT_PATH` (all default true; the last is read/logged only —
the router denies `routing.mode: direct`, which Gate/Operator own). A2A peers
come from `WFP_A2A_PEERS` (JSON; empty denies all peers). Rate limits wired
today are `WFP_CONCURRENT_PER_RELEASE`, `WFP_CONCURRENT_PER_WORKSPACE`, and
`WFP_EXCHANGE_RATE_PER_MIN`; other rate-limit buckets and body capture are
reserved. Readiness (`/readyz`) requires at least one compiled-in adapter and,
when wired, the Gate policy-pull probe and the Postgres ping. Shutdown is
graceful on SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
