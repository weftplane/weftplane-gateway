# weftplane-gateway

The agent data path of the [Weftplane](https://github.com/weftplane/weftplane)
platform: model routing across multiple providers, the MCP gateway contract,
the A2A endpoint, token budget caps, and the metering attribution feed Lens
ingests (§5 of [docs/design-gateway.md](docs/design-gateway.md)).

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## Status

**v1.0.0** — implemented per [docs/design-gateway.md](docs/design-gateway.md):

- **Provider abstraction + adapters** (`internal/adapter`) — Anthropic,
  OpenAI, Azure OpenAI behind one `ProviderAdapter` interface
  (§5.2): request shaping, recorded-fixture contract suites, usage
  extraction (streaming final-chunk aware), cost basis.
- **Routing** (`internal/router`) — resolved routing configuration
  (wfrouting/v1, §5.3), policy-constrained failover, retry/timeout
  budget, per-(provider, region) circuit breakers, streaming failover only
  before first token (§5.2).
- **Policy cache** (`internal/policy`) — `wfpolicy/v1` pull with a 30 s
  staleness bound and negative caching; stale/missing ⇒ fail closed
  `policy-unavailable` (§5.9).
- **Budgets** (`internal/budget`) — reservation/reconcile across
  release/project/workspace scopes (§5.4), exceeded semantics
  (`429 budget-exceeded` with RFC 9457 details), fail-closed staleness,
  reservation expiry sweep.
- **MCP proxy** (`internal/mcp`) — allowlist default-deny, the §5.6 SSRF
  range set with wholesale mixed-resolution refusal and per-connection IP
  pinning, https-only non-in-cluster upstreams.
- **A2A endpoint** (`internal/a2a`) — peer allowlist, lease-anchored origin
  validation, hop guard (`a2a.maxHops` default 2), origin-budget
  attribution (§5.7).
- **Metering** (`internal/metering`) — the §5.5 `usage.v1` attribute set
  behind a single redaction-hook chokepoint (§7.4), with batched
  write-behind emission and a durable Postgres outbox (`internal/outbox`).
- **Leases and authn** (`internal/lease`, `internal/exchange`) — ES256
  lease-scoped tokens, JWKS publication, `/v1/token/exchange`, and the
  `lease.v1` mTLS refresh service on :9443 (§5.8); an AgentRelease digest
  watcher (`internal/releases`) drives revocation.
- **HTTP surface** (`internal/server`) — deny-by-default authn, RFC 9457
  problem+json, `X-Request-Id`/`traceparent` propagation.

Open limitations and post-v1.0.0 roadmap are tracked in the design doc
(§10–§11).

## Documentation

- [docs/design-gateway.md](docs/design-gateway.md) — component design
- [api/openapi.yaml](api/openapi.yaml) — the agent-facing surface
- [api/schemas/usage-v1.json](api/schemas/usage-v1.json) — the Lens
  ingestion contract (producer side)
- [chart/README.md](chart/README.md) — Helm chart values

## Development

```sh
go build ./... && go vet ./... && go test ./...
```

Ports (§5.1): `8443` = agent token-auth listener (TLS via
`WFP_AGENT_TLS_CERT`/`_KEY`; plaintext with a warning when unset), `9443` =
internal ConnectRPC (mTLS; `WFP_INTERNAL_TLS_CERT`/`_KEY`/`_CLIENT_CA`),
`8081` = ops (`/healthz`, `/readyz`, `/metrics`; `PORT` overrides).
Provider keys resolve from labeled Secrets in `weftplane-keys` (§7.2);
local development can supply them via
`WFP_PROVIDER_KEY_ANTHROPIC` / `_OPENAI` / `_AZURE_OPENAI`. Durable state
(leases, metering outbox) requires the chart's `postgres.*` values;
without them the process runs in-memory. Shutdown is graceful on
SIGTERM/SIGINT.

## License

[Apache-2.0](LICENSE).
