# weftplane-gateway — Changelog

Inference and agent-traffic gateway: policy routing, metering, leases.

## v1.0.2 (2026-12-30)

### Added

- `/metrics` now exports budget counters: accepted reservations
  (`weftplane_gateway_budget_reservations_total`), degraded reservations
  from durable persist failures (`weftplane_gateway_budget_degraded_total`),
  denials by reason (`weftplane_gateway_budget_denied_total{reason="exceeded|unavailable|rate_limited"}`),
  and durable persist errors by operation
  (`weftplane_gateway_budget_persist_errors_total{operation="reserve|reconcile|release"}`).

### Fixed

- NetworkPolicy now allows destination-scoped post-DNAT kube-apiserver pod
  egress via `networkPolicy.apiserverPodPorts` (default `[6443]`; `[]` opts
  out) and `networkPolicy.apiserverPodCIDRs` (default `[]`; one `ipBlock` per
  validated IPv4/IPv6 CIDR; pin to node/pod CIDRs, `[0.0.0.0/0]` or `::/0`
  is an explicit any-destination opt-in) for the AgentRelease watcher and
  TokenReview path. A non-empty port list with no CIDRs fails the render
  (use `apiserverPodPorts: []` to omit the rule), and falsey scalar port
  values (`0`, `false`, `""`) are rejected rather than silently disabling
  the rule (`[]`/`"[]"`/`{}` remain valid opt-outs). On Calico/Canal/RKE2-style
  CNIs the existing `apiServerCIDR` `:443` rule alone did not match after
  kube-proxy DNAT, so TokenReview returned 503 `token-review-unavailable`
  and the watcher could not list/watch. The `apiServerCIDR` `:443` rule is
  unchanged.

## v1.0.1 (2026-12-05)

Re-cut from the consolidated post-GA main; republishes the component's
image and chart from current source.

- The chart's NetworkPolicy is values-driven: policy shape is
  configured through the `networkPolicy:` block in values.yaml instead
  of being fixed in the template.
- Lens ingest sink URLs are validated at startup: they must be
  `http://` or `https://` and must not carry embedded credentials
  (auth is header-only).

Install: `helm pull oci://ghcr.io/weftplane/weftplane-gateway --version
1.0.1` (image tag `v1.0.1`).

## v1.0.0

## Added

- Policy-constrained failover routing with circuit breakers and budget
  guards; budget reservation engine across release-project and workspace
  scopes.
- Pin-checked MCP proxy with per-tool allowlist; A2A v0.3.0 lease-anchored
  forwarding with hop guard and origin attribution.
- usage.v1 emitter with a redaction chokepoint (model, region, currency,
  budget scopes, attempt status scrubbed) and batching; durable Postgres
  usage outbox with idempotency dedup on `/v1/infer` (D-gw-08).
- Credential exchange (§5.8.5) with distinct per-kind failures; lease
  registry with ES256 mint/verify; `lease.v1.Refresh` over mTLS on :9443;
  AgentRelease digest watcher drives the refresh path.
- Runtime-policy pull client gated on the compiled document; lens
  usage-v1 ingest sink with terminal per-record rejects per the Lens
  202 ack.
- Ops `/metrics` exporter for emitter and outbox counters; env-backed
  provider key reader with TTL cache; IP-pinned range-checked egress
  transport (SSRF guard).

## Fixed

- Decompressed response streams are bounded (4 MiB manifest budget on
  the agent side; gateway bound on its own leg) — no unbounded gunzip.
- Emit/flush failures now warn loudly: a silent dead sink is invisible
  no more; outbox derives partition months from UTC.
- Fixed-width 32-byte JWK coordinates; policy docs naming a foreign
  release are refused.
- Lens ingest URL defaults to the canonical path (pathless URLs no
  longer 404 silently); ingest namespace/port parametrized in the chart.

## Fixed

- A stale budget window no longer permanently bricks a scope: the
  stale-deny path re-stamps the counter view so the next request has a
  live window while reserved tallies survive.
- Passthrough streaming forces usage reporting
  (`stream_options.include_usage`) so settle can never release a
  billed stream.

## Security

- Per-surface lease audiences are enforced — model, mcp, and a2a
  routes each require their own audience and fail closed (403
  `audience-not-granted`) before any handler or policy evaluation.
- `/v1/token/exchange` is per-source rate-limited (default 10/min,
  `WFP_EXCHANGE_RATE_PER_MIN`).
- Route/stream problem details are safe summaries per slug — dial
  failures no longer wrap the full upstream URL into the 502 detail.
- Credential redaction covers the hyphenated OpenAI key forms
  (`sk-proj-`, `sk-svcacct-`), identical to the lens redaction deny
  set.
