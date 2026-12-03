# Phase 4 wave-1 image: static Go build into a distroless runtime.
# Base images digest-pinned (scaffold baseline = weftplane-core Phase 1,
# review L-1).

# --- build ---
FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
ARG TARGETOS
ARG TARGETARCH
# go.sum* (glob) so the build context is correct before and after the first
# dependency lands (Phase-2 F-A class: a missing go.sum copy).
COPY go.mod go.sum* ./
COPY cmd/ cmd/
COPY internal/ internal/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags='-s -w' -o /out/weftplane-gateway ./cmd/gateway

# --- run ---
# Distroless + nonroot: no shell, no package manager, minimal attack surface.
# No HEALTHCHECK instruction: liveness/readiness are Kubernetes HTTP probes
# (/healthz, /readyz) configured in chart/templates/deployment.yaml.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/weftplane-gateway /weftplane-gateway
# 8443 = agent/Studio token-auth listener; 9443 = internal ConnectRPC mTLS
# (policy pull, lease refresh, events); 8081 = ops /healthz /readyz /metrics
# (docs/design-gateway.md §5.1, §9).
EXPOSE 8443 9443 8081
USER nonroot:nonroot
ENTRYPOINT ["/weftplane-gateway"]
