# weftplane-gateway chart

Helm chart for Weftplane Gateway
([repo](https://github.com/weftplane/weftplane-gateway)).

## Install

From the OCI registry (pinned release, chart 1.0.3):

```sh
helm install weftplane-gateway oci://ghcr.io/weftplane/weftplane-gateway --version 1.0.3
```

Or from a checkout of this repository:

```sh
helm install weftplane-gateway ./chart
```

A checkout install renders the image tag from the chart's `appVersion`
at the checked-out commit, so it does not pin a released version; prefer
the OCI path above for release installs. To pin an exact image digest
instead of a tag, set `--set image.digest=sha256:<64 lowercase hex>`
(`repository@digest`; a malformed digest fails the render).

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `2` | Initial Deployment replicas (design-gateway.md §9: 2–N; PDB `minAvailable: 1`); the HPA owns scaling when `autoscaling.enabled` |
| `autoscaling.enabled` / `minReplicas` / `maxReplicas` / `targetCPUUtilizationPercentage` | `true` / `2` / `10` / `70` | HorizontalPodAutoscaler (`autoscaling/v2`) over CPU utilization; disabled = fixed `replicaCount` |
| `autoscaling.extraMetrics` | `[]` | Custom HPA metrics appended verbatim to `spec.metrics` (e.g. an in-flight-streams Pods/External metric adapter) |
| `image.repository` | `ghcr.io/weftplane/weftplane-gateway` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag; defaults to `v<appVersion>`, ignored when `image.digest` is set |
| `image.digest` | `""` | Optional image digest pin, `sha256:<64 lowercase hex>`. When set, the Deployment renders `repository@digest` (tag ignored); a malformed digest fails the render |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | `[]` | Pull secrets for private registries |
| `agentPort` | `8443` | Agent/Studio listener (`/v1/infer`, passthrough, MCP, A2A, exchange, budget register, JWKS; lease-token authn on data paths) |
| `internalPort` | `9443` | Internal mTLS listener (`sa/*` allowlist): `lease.v1.Refresh` and teardown admin routes (`/v1/leases/revoke`, `/v1/budgets/close`); starts only when `leaseKeys.secretName` is wired |
| `opsPort` | `8081` | Ops (`/healthz`, `/readyz`, `/metrics`) |
| `service.type` | `ClusterIP` | Service type; `service.agentPort`/`internalPort`/`opsPort` mirror the container ports |
| `agentTls.secretName` | `""` | Secret with `tls.crt`/`tls.key` terminating 8443; empty = plaintext (dev only, logged) |
| `internalTls.secretName` / `clientCASecret` / `clientCAKey` | `""` / `""` / `ca.crt` | **Required for the internal listener**: 9443 is mTLS-only — server cert/key and client CA must all be set (three pieces, possibly across two secrets) or startup fails; there is no plaintext dev posture on 9443 |
| `leaseKeys.secretName` / `currentKey` / `previousKey` | `""` / `current.pem` / `""` | Pre-provisioned Secret holding the gateway's ES256 lease-signing keys (§5.8); private key material never renders from values. `previousKey` is set only during a rotation window (90-day dual-key overlap). `postgres.host` and `clusterName` are required **by the process at startup** when lease keys are wired (the chart does not enforce them at render time): without the durable store the process exits with `WFP_LEASE_KEY_CURRENT set but WFP_PG_HOST unset`; without `clusterName` the internal listener fails startup |
| `clusterName` | `""` | The cluster's own name — the first segment of release refs this gateway serves |
| `internalAllowedSAs` | `""` | 9443 caller allowlist override (§5.8): `ns/<ns>/sa/<name>` (namespace-pinned) or `sa/<name>` entries, comma-separated |
| `keysNamespace` | `weftplane-keys` | Rendered as `WFP_KEYS_NAMESPACE`; reserved for the labeled-Secret vault reader (§7.2). The current binary resolves provider keys from `WFP_PROVIDER_KEY_*` env vars and does not yet read Kubernetes Secrets |
| `gate.url` | `""` | Gate internal URL for `wfpolicy/v1` pulls (§5.9); unset = fail-closed policy. Setting it render-requires `gate.clientCertSecret` and `gate.caSecret` (the gate's 9443 is mTLS-only) |
| `gate.clientCertSecret` / `gate.caSecret` / `gate.caKey` | `""` / `""` / `ca.crt` | mTLS client leaf (CN-only `sa/gateway`) for the pull + the CA verifying the Gate serving cert; the first two become required at render when `gate.url` is set |
| `core.url` | `""` | Reserved; injected as `WFP_CORE_URL` when set, but the gateway does not read it or push `io.weftplane.gateway.decision` events. Leave empty |
| `lens.ingestURL` | `""` | Lens ingest API for `usage.v1` batches (§5.5) |
| `lens.ingestTokenSecret` | `""` | Secret read at key `token` as the per-cluster ingest Authorization bearer |
| `lens.ingestNamespace` / `lens.ingestPort` | `""` / `0` | NetworkPolicy egress target for the lens-ingest service; templates default to `weftplane-system` / `443` (dev placements override, e.g. plaintext `4318`) |
| `postgres.*` | `""` | Postgres `gateway` schema via the Gateway's own DB role (§4.1): durable usage outbox, idempotency keys, leases, and **durable budget counters** (`gateway.budget_counters`, loaded on cold/stale counters and persisted on reserve/reconcile/release). Unset = in-memory only: metering queue, idempotency, and budget counters do not survive replica restarts, and leases are unavailable (lease keys refuse to start) |
| `postgres.networkNamespace` | `""` | When set, scopes the NetworkPolicy DB-egress allow to that namespace; unset renders an explicit any-destination allow on the DB port (the host is usually a DNS name, which NetworkPolicy cannot express) |
| `serviceAccount.create` / `name` | `true` / `""` | Render the ServiceAccount (RBAC deny-by-default: TokenReview create + agentreleases get/list/watch only); optional name override |
| `features.mcpProxy` / `features.a2a` | `true` / `true` | Render to `WFP_FEATURE_MCP_PROXY` / `WFP_FEATURE_A2A`: gate the `/v1/mcp` and `/v1/a2a` proxies at runtime; `false` makes the route answer 501 (`not-implemented`) |
| `features.directPath` | `true` | Renders to `WFP_FEATURE_DIRECT_PATH` and is read/logged at startup; the gateway never proxies `routing.mode: direct` documents (Gate/Operator own direct-path rendering and Gate-pack can deny it, §11) |
| `a2aPeers` | `[]` | A2A peer registry (`WFP_A2A_PEERS`, JSON): entries `{workspace, release, digest, url, inCluster}` mapping an allowlisted peer identity (must match the origin policy's `a2a.peers`) to its gateway ingress URL. `url` must target the peer Gateway's `/v1/a2a` endpoint (e.g. `https://peer.example/v1/a2a`); an empty or `/` path is normalized to `/v1/a2a`. Unlisted peers fail closed with 403 `a2a-peer-not-allowed`; empty = deny all peers. Non-in-cluster URLs must be `https://`; `inCluster: true` allows plain `http://` over the cluster network |
| `rateLimits.exchangePerCaller` | `30` | `WFP_EXCHANGE_RATE_PER_MIN`: `/v1/token/exchange` attempts per caller per minute (each costs a TokenReview) |
| `rateLimits.concurrentPerRelease` / `concurrentPerWorkspace` | `10` / `200` | `WFP_CONCURRENT_PER_RELEASE` / `WFP_CONCURRENT_PER_WORKSPACE`: in-flight model-route concurrency caps (429 `rate-limited` when full) |
| `rateLimits.modelPerWorkspace` / `modelPerRelease` / `modelTokensPerMinute` / `mcpPerWorkspace` / `mcpPerRelease` / `a2aPerWorkspace` | §7.5 defaults | **Reserved** — present in `values.yaml` only; no template or process code consumes them yet |
| `bodyCaptureDefault` | `false` | Deny-side body-capture default (§7.4). **Reserved** — `usage.v1` records never carry bodies and no body-capture path exists; changing it has no effect |
| `providerEgress` | `[]` | Provider API egress values (host:port entries; informational only — hosts are not parsed). **Fail-closed:** empty renders no provider egress rule. Non-empty renders `:443` egress only when destination-pinned by `providerEgressCIDRs`, or when the explicit `providerEgressAllowAny: true` opt-in is set; non-empty with neither fails the render |
| `providerEgressCIDRs` | `[]` | Destination CIDR(s) for provider `:443` egress; one `ipBlock` per strictly validated IPv4/IPv6 CIDR (see [CIDR validation](#cidr-validation)). Catch-all entries (prefix length 0 for either family, e.g. `0.0.0.0/0`, `::/0`, `10.0.0.0/0`) are refused unless `providerEgressAllowAny: true` (any-destination mode ignores CIDRs). Invalid CIDRs fail the render |
| `providerEgressAllowAny` | `false` | Explicit opt-in for any-destination `:443` provider egress (`to: []`). Takes precedence over `providerEgressCIDRs` (ignored in this mode); documented warning is rendered in the policy. Prefer pinning `providerEgressCIDRs`. Must be a boolean — a string `"true"` fails the render |
| `networkPolicy.enabled` | `true` | Default-deny NetworkPolicy with the §7.7 allows (must be a real boolean; a null or non-boolean value fails the render); set `false` when a cluster-wide default-deny policy already governs the namespace (also skips CIDR/opt-in validation) |
| `networkPolicy.dnsPorts` | `[53, 853]` | DNS egress ports |
| `networkPolicy.studioIngressNamespaces` | `[]` | Namespaces allowed to reach the agent port with a projected token (H-2(b)); the studio is not an agent namespace and must not wear the agent-namespace label |
| `networkPolicy.gateCoreEgressNamespaces` | `[weftplane-system]` | Namespaces hosting the Gate/Core services the gateway dials at `:9443`; the egress rule renders when `gate.url` or `core.url` is set. Gate policy pull is the only wired dial today (`core.url` is reserved), and NetworkPolicy cannot express DNS names, so the namespace is the boundary |
| `networkPolicy.a2aPeerEgressNamespaces` | `[]` | Namespaces hosting in-cluster A2A peers (rendered when `a2aPeers` is non-empty): egress to those namespaces on `agentPort`. External https peers ride provider egress (`:443`) only when `providerEgress` is enabled with `providerEgressCIDRs` or `providerEgressAllowAny` |
| `networkPolicy.apiServerCIDR` | `""` | Pre-DNAT control-plane Service CIDR (strictly validated IPv4/IPv6, see [CIDR validation](#cidr-validation)) for the AgentRelease watcher + TokenReview `:443` allow; rendered only when `leaseKeys.secretName` and `apiServerCIDR` are set. Catch-all entries (prefix length 0) fail the render unless `networkPolicy.apiserverAllowAny: true`. Empty (default) renders no rule. On post-DNAT CNIs see `networkPolicy.apiserverPodPorts` below |
| `networkPolicy.apiserverPodPorts` | `[]` | Post-DNAT apiserver pod/node TCP ports (integers 1..65535) for the AgentRelease watcher + TokenReview path when `leaseKeys.secretName` is set; `[]` (default) renders no rule (fail-closed; CNIs preserving port 443 need nothing here); non-empty requires `networkPolicy.apiserverPodCIDRs`; falsey scalars (`0`, `false`, `""`) and invalid entries fail the render — see below |
| `networkPolicy.apiserverPodCIDRs` | `[]` | Destination CIDR(s) for the post-DNAT apiserver allow, rendered as one `ipBlock` per strictly validated IPv4/IPv6 CIDR under the same `leaseKeys.secretName` gate. Pin to the cluster's node/pod CIDRs in production; catch-all entries (prefix length 0, e.g. `0.0.0.0/0` or `::/0`) fail the render unless `networkPolicy.apiserverAllowAny: true` (no default). Empty with non-empty `apiserverPodPorts` fails the render — set `apiserverPodPorts: []` to omit the rule — see below |
| `networkPolicy.apiserverAllowAny` | `false` | Explicit opt-in permitting catch-all entries (prefix length 0 for either family, e.g. `0.0.0.0/0`, `::/0`, `10.0.0.0/0`) in `networkPolicy.apiServerCIDR` and `networkPolicy.apiserverPodCIDRs`. It only permits catch-all entries: empty lists still render no rule. Must be a boolean — a string `"true"` fails the render |
| `resources` | design-gateway.md §9 baseline | Pod resources |
| `probes.livenessPath` / `readinessPath` | `/healthz` / `/readyz` | Probe paths. `/readyz` checks at least one adapter is compiled in, plus — when wired — the Gate policy-pull probe (`gate.url`) and the Postgres gateway-schema ping (`postgres.host`); any failing dependency answers 503 |

### CIDR validation

Every chart CIDR input (`networkPolicy.apiServerCIDR`,
`networkPolicy.apiserverPodCIDRs`, `providerEgressCIDRs`) is validated
strictly at render time and fails the render when malformed:

- IPv4: exactly four decimal octets (`0`–`255`), prefix `0`–`32`
  (`a.b.c.d/prefix`).
- IPv6: `1`–`4` hex-digit groups; no dots, whitespace, or zone id. At most
  one `::`; without `::` exactly 8 groups; with `::` fewer than 8 groups.
  Prefix `0`–`128` (`addr/prefix`).
- Catch-all means prefix length `0` for either family (e.g. `0.0.0.0/0`,
  `::/0`, `10.0.0.0/0`), detected semantically rather than by exact text.
  `networkPolicy.apiServerCIDR` / `apiserverPodCIDRs` catch-alls require
  `networkPolicy.apiserverAllowAny: true`; `providerEgressCIDRs` catch-alls
  require `providerEgressAllowAny: true`.
- Both `apiserverAllowAny` and `providerEgressAllowAny` must be booleans
  (`kindIs "bool"`); a string `"true"` fails the render. They only permit
  catch-all entries — they never emit a rule for an empty CIDR list.

### Provider egress (`providerEgress`, `providerEgressCIDRs`, `providerEgressAllowAny`)

Provider egress is fail-closed and empty by default (`providerEgress: []`):
the rendered NetworkPolicy carries no provider egress rule and no
`0.0.0.0/0` default. `providerEgress` is informational — the listed
`host:port` entries are not parsed by the template.

- **Pinned (recommended):** set `providerEgress` to the provider endpoints and
  `providerEgressCIDRs` to the destination IPv4/IPv6 CIDR(s) (strict syntax
  above). The chart renders one `ipBlock` per validated CIDR on port `443`.
  Malformed entries fail the render; catch-all entries (prefix length `0`,
  e.g. `0.0.0.0/0` or `::/0`) are refused in this list (use
  `providerEgressAllowAny: true` for any-destination egress).
- **Explicit any-destination opt-in:** set `providerEgressAllowAny: true`.
  This renders the legacy any-destination `:443` rule (`to: []`) with a
  warning comment, and takes precedence over `providerEgressCIDRs` (which is
  ignored in this mode). Use only where provider IPs cannot be pinned.
- **Neither configured:** a non-empty `providerEgress` with an empty
  `providerEgressCIDRs` and `providerEgressAllowAny: false` fails the render
  with an actionable error. To disable provider egress entirely, leave
  `providerEgress: []`.

### `networkPolicy.apiServerCIDR`, `networkPolicy.apiserverPodPorts`, `networkPolicy.apiserverPodCIDRs`, and `networkPolicy.apiserverAllowAny`

`apiServerCIDR` renders a `:443` ipBlock allow for the AgentRelease watcher
(`list/watch`) and TokenReview path when `leaseKeys.secretName` is set
(`templates/networkpolicy.yaml`). It follows the pre-DNAT control-plane
Service VIP convention; the value is validated as a strict IPv4/IPv6 CIDR
(see [CIDR validation](#cidr-validation)) and an empty value (default)
renders no rule. Catch-all entries (prefix length `0`) fail the render
unless `networkPolicy.apiserverAllowAny: true`.

On Calico/Canal/RKE2-style CNIs, NetworkPolicy is evaluated after kube-proxy
DNATs `kubernetes.default:443` to the apiserver's node/pod port (commonly
`6443`), so a `:443` rule alone blackholes. `apiserverPodPorts` (default
`[]`, fail-closed — no rule) adds a TCP allow for each listed integer port
(1..65535; invalid entries and falsey scalars `0`/`false`/`""` fail the
render) under the same `leaseKeys.secretName` gate. The destination is the
post-DNAT apiserver node/pod IP, not the Service VIP.

`apiserverPodCIDRs` (default `[]`) supplies the destination scope: the chart
renders one `ipBlock` per strictly validated IPv4/IPv6 CIDR in a single
egress rule alongside the validated ports. Pin it to the cluster's node/pod
CIDRs in production; catch-all entries (prefix length `0`, e.g. `0.0.0.0/0`
or `::/0`) fail the render unless `networkPolicy.apiserverAllowAny: true`
(there is no default CIDR). A non-empty `apiserverPodPorts` with an empty
`apiserverPodCIDRs` fails the render; set `apiserverPodPorts: []` to omit
the post-DNAT rule on CNIs that preserve port 443 (`[]`, `"[]"`, and `{}`
are valid opt-outs). Invalid CIDRs fail the render. The `apiServerCIDR`
`:443` rule is unchanged.

`apiserverAllowAny` (default `false`) is the explicit opt-in that permits
catch-all entries in `apiServerCIDR` and `apiserverPodCIDRs`; it must be a
boolean. It only permits catch-all entries and never creates a rule when
the lists are empty.

The ClusterRole grants exactly what the shipped code paths use:
`tokenreviews` create (the `/v1/token/exchange` service-account path) and
`agentreleases` get/list/watch (the digest watcher behind lease refresh and
revocation). The ServiceAccount automounts its token only when
`leaseKeys.secretName` is set; otherwise it renders with
`automountServiceAccountToken: false`. The current vault reader is env-backed
(`WFP_PROVIDER_KEY_*`); labeled-Secret resolution in `keysNamespace` is the
§7.2 target and the chart grants no Secret access. The chart never renders
key material — do not put provider keys in values.
