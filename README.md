# weftplane-gateway

The agent data path of the [Weftplane](https://github.com/weftplane/weftplane)
platform: model routing across multiple providers, the MCP gateway contract,
the A2A endpoint, token budget enforcement, lease-based authentication, and
the metering attribution feed Lens ingests
([docs/design-gateway.md](docs/design-gateway.md)).

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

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
  release/project/workspace scopes, cost ceilings, fail-closed staleness,
  reservation expiry sweep, and a per-run budget registry for studio runs
  (`POST /v1/budgets/register`, clamped by the deployment ceiling). Run-lease
  requests resolve their budget scopes from the registered run budget;
  unknown or closed runs fail closed.
- **MCP proxy** (`internal/mcp`) — default-deny route pin and per-tool
  allowlists, SSRF range checks with wholesale refusal of mixed-resolution
  answers and per-connection IP pinning, and https-only non-in-cluster
  upstreams.
- **A2A endpoint** (`internal/a2a`) — default-deny peer allowlist,
  lease-anchored origin validation, hop guard (`X-WFP-Hops`, `maxHops`
  default 2), and origin-budget attribution.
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
`WFP_AGENT_TLS_CERT`/`_KEY`; plaintext with a warning when unset), `9443` =
internal mTLS listener (`WFP_INTERNAL_TLS_CERT`/`_KEY`/`_CLIENT_CA`) serving
lease refresh and teardown admin routes (started when lease keys are
configured), `8081` = ops (`/healthz`, `/readyz`, `/metrics`; `PORT`
overrides). Provider keys resolve from labeled Secrets in `weftplane-keys`;
local development can supply them via `WFP_PROVIDER_KEY_ANTHROPIC` /
`_OPENAI` / `_AZURE_OPENAI`. Durable leases require Postgres
(`WFP_PG_HOST`/`_PORT`/`_DATABASE`/`_USER`/`_PASSWORD`); without it the
metering path runs in-memory. Lease keys load from `WFP_LEASE_KEY_CURRENT`
(and `WFP_LEASE_KEY_PREVIOUS` during rotation) with `WFP_CLUSTER_NAME` and
`WFP_INTERNAL_ALLOWED_SAS`. Shutdown is graceful on SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
