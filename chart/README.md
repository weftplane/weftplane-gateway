# weftplane-gateway chart

Helm chart for Weftplane Gateway
([repo](https://github.com/weftplane/weftplane-gateway)).

## Install

From the OCI registry (pinned release, chart 1.0.1):

```sh
helm install weftplane-gateway oci://ghcr.io/weftplane/weftplane-gateway --version 1.0.1
```

Or from a checkout of this repository:

```sh
helm install weftplane-gateway ./chart
```

A checkout install renders the image tag from the chart's `appVersion`
at the checked-out commit, so it does not pin a released version; prefer
the OCI path above for release installs.

## Values

| Key | Default | Description |
|---|---|---|
| `replicaCount` | `2` | Deployment replicas (design-gateway.md §9: 2–N; PDB `minAvailable: 1`) |
| `image.repository` | `ghcr.io/weftplane/weftplane-gateway` | Container image |
| `image.tag` | `""` (chart `appVersion`) | Image tag |
| `image.pullPolicy` | `IfNotPresent` | Image pull policy |
| `imagePullSecrets` | `[]` | Pull secrets for private registries |
| `agentPort` | `8443` | Agent/Studio listener (`/v1/infer`, passthrough, MCP, A2A, exchange, budget register, JWKS; lease-token authn on data paths) |
| `internalPort` | `9443` | Internal mTLS listener (`sa/*` allowlist): `lease.v1.Refresh` and teardown admin routes (`/v1/leases/revoke`, `/v1/budgets/close`); starts only when `leaseKeys.secretName` is wired |
| `opsPort` | `8081` | Ops (`/healthz`, `/readyz`, `/metrics`) |
| `service.type` | `ClusterIP` | Service type; `service.agentPort`/`internalPort`/`opsPort` mirror the container ports |
| `agentTls.secretName` | `""` | Secret with `tls.crt`/`tls.key` terminating 8443; empty = plaintext (dev only, logged) |
| `internalTls.secretName` / `clientCASecret` / `clientCAKey` | `""` / `""` / `ca.crt` | **Required for the internal listener**: 9443 is mTLS-only — server cert/key and client CA must all be set (three pieces, possibly across two secrets) or startup fails; there is no plaintext dev posture on 9443 |
| `leaseKeys.secretName` / `currentKey` / `previousKey` | `""` / `current.pem` / `""` | Pre-provisioned Secret holding the gateway's ES256 lease-signing keys (§5.8); private key material never renders from values. `previousKey` is set only during a rotation window (90-day dual-key overlap). Requires `postgres.host` and `clusterName` |
| `clusterName` | `""` | The cluster's own name — the first segment of release refs this gateway serves |
| `internalAllowedSAs` | `""` | 9443 caller allowlist override (§5.8): `ns/<ns>/sa/<name>` (namespace-pinned) or `sa/<name>` entries, comma-separated |
| `keysNamespace` | `weftplane-keys` | Namespace the vault reader resolves labeled provider-key Secrets from (§7.2) |
| `gate.url` | `""` | Gate internal URL for `wfpolicy/v1` pulls (§5.9); unset = fail-closed policy. Setting it render-requires `gate.clientCertSecret` and `gate.caSecret` (the gate's 9443 is mTLS-only) |
| `gate.clientCertSecret` / `gate.caSecret` / `gate.caKey` | `""` / `""` / `ca.crt` | mTLS client leaf (CN-only `sa/gateway`) for the pull + the CA verifying the Gate serving cert; the first two become required at render when `gate.url` is set |
| `core.url` | `""` | Reserved; injected as `WFP_CORE_URL` when set, but gateway 1.0.1 does not read it or push `io.weftplane.gateway.decision` events. Leave empty |
| `lens.ingestURL` | `""` | Lens ingest API for `usage.v1` batches (§5.5) |
| `lens.ingestTokenSecret` | `""` | Secret read at key `token` as the per-cluster ingest Authorization bearer |
| `lens.ingestNamespace` / `lens.ingestPort` | `""` / `0` | NetworkPolicy egress target for the lens-ingest service; templates default to `weftplane-system` / `443` (dev placements override, e.g. plaintext `4318`) |
| `postgres.*` | `""` | Postgres `gateway` schema via the Gateway's own DB role (§4.1); unset = in-memory only (reservations do not survive replica restarts) |
| `postgres.networkNamespace` | `""` | When set, scopes the NetworkPolicy DB-egress allow to that namespace; unset renders an explicit any-destination allow on the DB port (the host is usually a DNS name, which NetworkPolicy cannot express) |
| `serviceAccount.create` / `name` | `true` / `""` | Render the ServiceAccount (RBAC deny-by-default: TokenReview create + agentreleases get/list/watch only); optional name override |
| `features.*` | `true` | `gateway.mcpProxy` / `gateway.a2a` / `gateway.directPath` feature flags (§9). **Not wired by chart 1.0.1** — present in `values.yaml` only; no template renders them and changing them has no effect |
| `rateLimits.*` | §7.5 defaults | Per-replica rate-limit defaults (§7.5). **Not wired by chart 1.0.1** — present in `values.yaml` only; no template or env var consumes them |
| `bodyCaptureDefault` | `false` | Deny-side body-capture default (§7.4). **Not wired by chart 1.0.1** — present in `values.yaml` only; changing it has no effect |
| `providerEgress` | `[api.anthropic.com:443, api.openai.com:443]` | Provider API egress values. **Not a per-host allowlist:** any non-empty value renders a single any-destination `:443` allow rule (the listed hosts are not parsed); empty disables the rule. Use an egress proxy/cluster policy to narrow provider access |
| `networkPolicy.enabled` | `true` | Default-deny NetworkPolicy with the §7.7 allows; set `false` when a cluster-wide default-deny policy already governs the namespace |
| `networkPolicy.dnsPorts` | `[53, 853]` | DNS egress ports |
| `networkPolicy.studioIngressNamespaces` | `[]` | Namespaces allowed to reach the agent port with a projected token (H-2(b)); the studio is not an agent namespace and must not wear the agent-namespace label |
| `networkPolicy.gateCoreEgressNamespaces` | `[weftplane-system]` | Namespaces hosting the Gate/Core services the gateway dials at `:9443`; the egress rule renders when `gate.url` or `core.url` is set. Gate policy pull is the only wired dial today (`core.url` is reserved), and NetworkPolicy cannot express DNS names, so the namespace is the boundary |
| `networkPolicy.apiServerCIDR` | `""` | Control-plane CIDR for the AgentRelease watcher + TokenReview calls; rendered only when `leaseKeys.secretName` is set. The ipBlock rule hardcodes port 443 — see below |
| `resources` | design-gateway.md §9 baseline | Pod resources |
| `probes.livenessPath` / `readinessPath` | `/healthz` / `/readyz` | Probe paths |

### `networkPolicy.apiServerCIDR` and the port-443 hardcode

The `apiServerCIDR` ipBlock rule **hardcodes `- port: 443`**
(`templates/networkpolicy.yaml`). On distributions where kube-apiserver
serves a different pod-side port — kubeadm/RKE2/k3s style hosts DNAT
`6443` to the apiserver — NetworkPolicies match post-DNAT, so TokenReview
and AgentRelease-watch egress blackholes when `apiServerCIDR` is set (the
gateway chart has no pod-port knob). Workarounds: leave `apiServerCIDR`
unset, ensure the apiserver is reachable on pod port 443, or pin the CIDR
knowing 443 is the only port allowed.

The ClusterRole grants exactly what the shipped code paths use:
`tokenreviews` create (the `/v1/token/exchange` service-account path) and
`agentreleases` get/list/watch (the digest watcher behind lease refresh and
revocation). The ServiceAccount automounts its token only when
`leaseKeys.secretName` is set; otherwise it renders with
`automountServiceAccountToken: false`. Provider-key Secrets in
`keysNamespace` are resolved at request time by the vault reader; the chart
never renders key material.
