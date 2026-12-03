# weftplane-gateway chart

Helm chart for Weftplane Gateway
([repo](https://github.com/weftplane/weftplane-gateway)).

## Install

```sh
helm install weftplane-gateway ./chart
```

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `2` | Deployment replicas (design-gateway.md §9: 2–N; PDB `minAvailable: 1`) |
| `image.repository` | `ghcr.io/weftplane/weftplane-gateway` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag |
| `agentPort` | `8443` | Agent/Studio token-auth listener (§5.1) |
| `internalPort` | `9443` | Internal ConnectRPC (mTLS `sa/*`): lease refresh, policy pull, events |
| `opsPort` | `8081` | Ops (`/healthz`, `/readyz`, `/metrics`) |
| `agentTls.secretName` | `""` | Secret with `tls.crt`/`tls.key` terminating 8443; empty = plaintext (dev only, logged) |
| `internalTls.secretName` / `clientCASecret` | `""` | 9443 server keypair + the CA bundle verifying `sa/*` callers (mTLS) |
| `leaseKeys.secretName` / `currentKey` / `previousKey` | `""` | Pre-provisioned Secret holding the gateway's ES256 lease-signing keys (§5.8); private key material never renders from values. `previousKey` is set only during a rotation window (90-day dual-key overlap). Requires `postgres.host` and `clusterName` |
| `clusterName` | `""` | The cluster's own name — the first segment of release refs this gateway serves |
| `internalAllowedSAs` | `""` | 9443 caller allowlist override (§5.8): `ns/<ns>/sa/<name>` (namespace-pinned) or `sa/<name>` entries, comma-separated |
| `keysNamespace` | `weftplane-keys` | Namespace the vault reader resolves labeled provider-key Secrets from (§7.2) |
| `gate.url` | `""` | Gate internal URL for `wfpolicy/v1` pulls (§5.9); unset = fail-closed policy |
| `gate.clientCertSecret` / `gate.caSecret` / `gate.caKey` | `""` | mTLS client leaf for the pull + the CA verifying the Gate serving cert |
| `core.url` | `""` | Core internal URL for `io.weftplane.gateway.decision` pushes |
| `lens.ingestURL` | `""` | Lens ingest API for `usage.v1` batches (§5.5) |
| `lens.ingestTokenSecret` | `""` | Secret read at key `token` as the per-cluster ingest Authorization bearer |
| `postgres.*` | `""` | Postgres `gateway` schema via the Gateway's own DB role (§4.1); unset = in-memory only (reservations do not survive replica restarts) |
| `features.*` | `true` | `gateway.mcpProxy` / `gateway.a2a` / `gateway.directPath` feature flags (§9) |
| `rateLimits.*` | §7.5 defaults | Per-replica rate-limit buckets (no code-path constants) |
| `bodyCaptureDefault` | `false` | Deny-side body-capture default (§7.4); workspace opt-in rides compiled policy |
| `providerEgress` | `[api.anthropic.com:443, api.openai.com:443]` | Provider API egress allowlist (air-gapped installs may mirror these endpoints) |
| `networkPolicy.enabled` | `true` | Default-deny NetworkPolicy with the §7.7 allows; set `false` when a cluster-wide default-deny policy already governs the namespace |
| `resources` | design-gateway.md §9 baseline | Pod resources |
| `probes.livenessPath` / `readinessPath` | `/healthz` / `/readyz` | Probe paths |

The ClusterRole grants exactly what the shipped code paths use:
`tokenreviews` create (the `/v1/token/exchange` service-account path) and
`agentreleases` get/list/watch (the digest watcher behind lease refresh and
revocation). The ServiceAccount automounts its token only when
`leaseKeys.secretName` is set; otherwise it renders with
`automountServiceAccountToken: false`. Provider-key Secrets in
`keysNamespace` are resolved at request time by the vault reader; the chart
never renders key material.
