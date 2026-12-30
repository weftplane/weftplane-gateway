// Command gateway is the Weftplane Gateway entry point
// (docs/design-gateway.md §5.1, §9).
//
// Ports: 8443 = agent/Studio token-auth listener (lease tokens, never
// mTLS); 9443 = internal mTLS listener (lease refresh for the Operator
// plus teardown admin routes; policy pull dials Gate's 9443; decision
// events to Core are reserved); 8081 = ops (/healthz, /readyz, /metrics).
// AGENT_PORT, INTERNAL_PORT, OPS_PORT
// override (OPS_PORT also via PORT, matching the sibling services).
//
// TLS: WFP_AGENT_TLS_CERT and WFP_AGENT_TLS_KEY terminate 8443 — set both
// for TLS, neither for local plaintext (the process logs a warning).
// WFP_INTERNAL_TLS_CERT, WFP_INTERNAL_TLS_KEY, and WFP_INTERNAL_CLIENT_CA
// terminate 9443 (mTLS-only).
//
// Runtime posture: the agent surface is wired end-to-end with
// deny-by-default lease authn (no resolver configured → 401 on every
// request), so the deployment can run hot without serving
// unauthenticated traffic. The JWKS resolver (8443) and the ConnectRPC
// mTLS listener (9443) complete the surface; Postgres-backed state
// (usage_outbox, leases, idempotency, budget_counters) is live when
// WFP_PG_HOST is set.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/weftplane/weftplane-gateway/internal/a2a"
	"github.com/weftplane/weftplane-gateway/internal/a2apeers"
	"github.com/weftplane/weftplane-gateway/internal/adapter"
	"github.com/weftplane/weftplane-gateway/internal/budget"
	"github.com/weftplane/weftplane-gateway/internal/exchange"
	"github.com/weftplane/weftplane-gateway/internal/lease"
	"github.com/weftplane/weftplane-gateway/internal/leaseadmin"
	"github.com/weftplane/weftplane-gateway/internal/leaseapi"
	"github.com/weftplane/weftplane-gateway/internal/lens"
	"github.com/weftplane/weftplane-gateway/internal/mcp"
	"github.com/weftplane/weftplane-gateway/internal/metering"
	"github.com/weftplane/weftplane-gateway/internal/metrics"
	"github.com/weftplane/weftplane-gateway/internal/outbox"
	"github.com/weftplane/weftplane-gateway/internal/policy"
	"github.com/weftplane/weftplane-gateway/internal/policyrpclient"
	"github.com/weftplane/weftplane-gateway/internal/releases"
	"github.com/weftplane/weftplane-gateway/internal/resolver"
	"github.com/weftplane/weftplane-gateway/internal/router"
	"github.com/weftplane/weftplane-gateway/internal/server"
	"github.com/weftplane/weftplane-gateway/internal/ssrf"
	"github.com/weftplane/weftplane-gateway/internal/vault"
)

const (
	defaultOpsPort     = "8081"
	defaultAgentPort   = "8443"
	defaultInternalPrt = "9443"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("gateway failed", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Metering outbox: the Lens ingest sink (§5.5, C8→C9) when
	// WFP_LENS_INGEST_URL is set (chart: lens.ingestURL); otherwise the
	// debug-log sink. The chokepoint, batching, and backlog
	// accounting are live in both postures.
	var sink metering.Sink = metering.SinkFunc(func(_ context.Context, batch []metering.Record) error {
		for i := range batch {
			log.Debug("usage record", "record", batch[i])
		}
		return nil
	})
	var lensSink *lens.Sink
	if url := os.Getenv("WFP_LENS_INGEST_URL"); url != "" {
		ingest, err := lens.New(lens.Options{
			URL:   url,
			Token: os.Getenv("WFP_LENS_INGEST_TOKEN"),
			Log:   log,
		})
		if err != nil {
			return err
		}
		sink = ingest
		lensSink = ingest
		log.Info("lens ingest sink enabled")
	}
	// Durable outbox: the gateway-schema Postgres store
	// makes Emit the zero-loss boundary — records survive replica kill
	// and drain oldest-first to the sink. Absent (WFP_PG_HOST unset) the
	// in-memory queue applies.
	var store metering.RecordStore
	var pgStore *outbox.Store
	if host := os.Getenv("WFP_PG_HOST"); host != "" {
		st, err := openOutbox(ctx, log)
		if err != nil {
			return err
		}
		defer st.Close()
		store, pgStore = st, st
	}
	budgets := budget.NewEngine(budget.NoopStore{})
	if pgStore != nil {
		budgets = budget.NewEngine(pgStore)
		if err := budgets.Sweep(ctx); err != nil {
			log.Warn("budget reservation sweep failed", "err", err)
		}
		go outboxMaintenance(ctx, pgStore, log, budgets)
	}
	meter := metering.New(sink, metering.Options{Store: store, Log: log})
	go meter.Start(ctx)

	// One replica-local policy cache serves both surfaces (§3.4): the
	// agent hot path and the lease-refresh policy check. The fetcher is
	// the Gate pull client when WFP_GATE_URL is wired; unset
	// keeps the fail-closed stub — every lookup denies policy-unavailable.
	var fetcher policy.Fetcher = stubFetcher{}
	var probe policyProber
	if url := os.Getenv("WFP_GATE_URL"); url != "" {
		fc, err := policyrpclient.New(policyrpclient.Config{
			URL:        url,
			ClientCert: os.Getenv("WFP_GATE_CLIENT_CERT"),
			ClientKey:  os.Getenv("WFP_GATE_CLIENT_KEY"),
			CA:         os.Getenv("WFP_GATE_CA"),
		})
		if err != nil {
			return err
		}
		fetcher = fc
		probe = fc
		log.Info("gate policy pull enabled", "url", url)
	}
	polCache := policy.NewCache(fetcher)

	// The lease keyset drives both authn surfaces (§5.8): the 8443
	// resolver, JWKS, and exchanger and the 9443 refresh share one load.
	// Without keys, 8443 keeps its deny-by-default posture and 9443
	// never starts.
	var auth *leaseAuth
	runs := budget.NewRunBudgets()
	// The deployment budget ceiling (§4.4): the single clamp authority
	// the per-run register applies (zero defers to the proposed cap on
	// that dimension).
	ceiling := budgetCeiling{
		tokens:     envInt64("WFP_BUDGET_CEILING_TOKENS", 0),
		costMicros: envInt64("WFP_BUDGET_CEILING_COST_MICROS", 0),
	}
	if ceiling.tokens > 0 || ceiling.costMicros > 0 {
		log.Info("budget ceiling configured", "tokens", ceiling.tokens, "costMicros", ceiling.costMicros)
	}
	if os.Getenv("WFP_LEASE_KEY_CURRENT") != "" {
		if pgStore == nil {
			return errors.New("WFP_LEASE_KEY_CURRENT set but WFP_PG_HOST unset — leases are durable (§5.8)")
		}
		a, err := buildAuth(log, pgStore)
		if err != nil {
			return err
		}
		auth = a
	}

	// Provider egress: the shared SSRF-checked, IP-pinned transport
	// serves all three compiled-in adapters.
	registry := adapter.NewRegistry(adapter.RegistryConfig{
		HTTPClient:      &http.Client{Transport: ssrf.Transport(nil)},
		BaseURLs:        baseURLs(),
		AzureAPIVersion: envOr("WFP_AZURE_API_VERSION", ""),
	})

	features := featureFlagsFromEnv()
	peers, err := a2apeers.Parse(os.Getenv("WFP_A2A_PEERS"))
	if err != nil {
		return err
	}
	log.Info("feature flags",
		"mcpProxy", features.mcpProxy, "a2a", features.a2a,
		"directPath", features.directPath, "a2aPeers", len(os.Getenv("WFP_A2A_PEERS")) > 0)

	agentAddr := ":" + envOr("AGENT_PORT", defaultAgentPort)
	agentTLS, err := tlsConfigFromEnv("WFP_AGENT_TLS_CERT", "WFP_AGENT_TLS_KEY")
	if err != nil {
		return err
	}
	agent := &http.Server{
		Addr:              agentAddr,
		Handler:           agentServer(log, polCache, registry, meter, pgStore, auth, runs, budgets, ceiling, features, peers),
		ReadHeaderTimeout: 10 * time.Second,
		TLSConfig:         agentTLS,
	}
	errCh := make(chan error, 3)
	go func() {
		if agentTLS == nil {
			log.Warn("agent listener serving PLAINTEXT (dev posture) — set WFP_AGENT_TLS_CERT/_KEY for TLS")
			errCh <- agent.ListenAndServe()
			return
		}
		errCh <- agent.ListenAndServeTLS("", "")
	}()

	// 9443: the internal ConnectRPC listener (§5.8 lease refresh) wires
	// only when lease signing keys are present; every missing dependency
	// degrades to per-request denial, misconfiguration fails startup.
	var internalSrv *http.Server
	if auth != nil {
		internalSrv, err = buildInternal(ctx, log, polCache, auth, runs)
		if err != nil {
			return err
		}
		go func() { errCh <- internalSrv.ListenAndServeTLS("", "") }()
	}

	opsSrv, err := opsServer(log, pgStore, meter, lensSink, registry, probe, budgets)
	if err != nil {
		return err
	}
	go func() { errCh <- opsSrv.ListenAndServe() }()

	log.Info("gateway serving",
		"agent", agentAddr, "ops", opsSrv.Addr,
		"internalPort", envOr("INTERNAL_PORT", defaultInternalPrt),
		"internalLeases", internalSrv != nil)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = agent.Shutdown(shutdownCtx)
	if internalSrv != nil {
		_ = internalSrv.Shutdown(shutdownCtx)
	}
	return opsSrv.Shutdown(shutdownCtx)
}

// budgetCeiling is the deployment's §4.4 clamp authority for the
// per-run register (zero on a dimension defers to the proposal).
type budgetCeiling struct {
	tokens     int64
	costMicros int64
}

// agentServer builds the C8 surface. With no lease keyset the auth
// bundle is nil (deny-by-default): every request gets 401
// lease-invalid and the JWKS/exchange endpoints stay not-implemented —
// no anonymous pass-through.
func agentServer(log *slog.Logger, polCache *policy.Cache, registry *adapter.Registry, meter *metering.Emitter, pg *outbox.Store, auth *leaseAuth, runs *budget.RunBudgets, budgets *budget.Engine, ceiling budgetCeiling, features featureFlags, peers server.A2AResolver) http.Handler {
	keys := vault.NewCachedReader(vault.EnvReader{})
	ssrfClient := &http.Client{Transport: ssrf.Transport(nil)}
	plainClient := &http.Client{}
	rt := router.New(router.Deps{
		Registry:                      registry,
		Policies:                      polCache,
		Budgets:                       budgets,
		Keys:                          keys,
		Meter:                         meter,
		Concurrency:                   router.NewConcurrencyGuard(),
		DefaultConcurrentReleaseCap:   envInt("WFP_CONCURRENT_PER_RELEASE", 0),
		DefaultConcurrentWorkspaceCap: envInt("WFP_CONCURRENT_PER_WORKSPACE", 0),
	})
	cfg := server.Config{
		Router:                  rt,
		ExchangeRateLimit:       envInt("WFP_EXCHANGE_RATE_PER_MIN", 0),
		Runs:                    runs,
		BudgetCeilingTokens:     ceiling.tokens,
		BudgetCeilingCostMicros: ceiling.costMicros,
	}
	if features.mcpProxy {
		cfg.MCP = mcp.New(mcp.Deps{
			Policies:    polCache,
			Keys:        keys,
			Meter:       meter,
			SSRFClient:  ssrfClient,
			PlainClient: plainClient,
		})
	}
	if features.a2a {
		var lr server.LeaseResolver
		var origins *lease.OriginCodec
		if auth != nil {
			lr = auth.resolver
			if len(auth.signers) > 0 {
				origins = &lease.OriginCodec{Signer: auth.signers[0], Keys: lease.VerifyKeys(auth.signers)}
			}
		}
		cfg.A2A = a2a.New(a2a.Deps{
			Policies:    polCache,
			Validator:   originValidator{resolver: lr},
			Budgets:     budgets,
			SSRFClient:  ssrfClient,
			PlainClient: plainClient,
			Meter:       meter,
			Origins:     origins,
		})
		cfg.A2APeers = peers
	}
	// A nil *outbox.Store must stay OUT of the interface — a typed-nil
	// would defeat the server's nil check and panic on the keyed path.
	if pg != nil {
		cfg.Idempotency = pg
	}
	if auth != nil {
		cfg.Resolver = auth.resolver
		cfg.JWKS = auth.jwks
		cfg.Exchanger = auth.exch
		// The studio credential validator rides the same keyset bundle:
		// the register surface's TokenReview + studio-class check.
		cfg.StudioAuth = auth.exch
	}
	return server.New(cfg)
}

// featureFlags are the runtime feature flags (§9): mcpProxy and a2a gate
// the egress proxies; directPath is read for observability only — the
// gateway never proxies routing.mode=direct documents (Gate/Operator own
// direct-path rendering).
type featureFlags struct {
	mcpProxy   bool
	a2a        bool
	directPath bool
}

func featureFlagsFromEnv() featureFlags {
	return featureFlags{
		mcpProxy:   envBool("WFP_FEATURE_MCP_PROXY", true),
		a2a:        envBool("WFP_FEATURE_A2A", true),
		directPath: envBool("WFP_FEATURE_DIRECT_PATH", true),
	}
}

// originValidator anchors A2A origins with the same lease resolver as
// the agent surface; no resolver fails closed.
type originValidator struct {
	resolver server.LeaseResolver
}

func (v originValidator) ValidateOrigin(ctx context.Context, token string) (*a2a.Origin, error) {
	if v.resolver == nil {
		return nil, errors.New("no lease resolver configured")
	}
	l, err := v.resolver.Resolve(ctx, token)
	if err != nil {
		return nil, err
	}
	return &a2a.Origin{
		ReleaseRef:    l.ReleaseRef,
		ReleaseDigest: l.ReleaseDigest,
		Release:       l.Release,
		WorkspaceID:   l.WorkspaceID,
		ProjectID:     l.ProjectID,
		LeaseID:       l.LeaseID,
	}, nil
}

// leaseAuth is the authn bundle: one keyset, several consumers —
// the 8443 resolver, the published JWKS, the session-lease exchanger,
// and the 9443 service's signers — plus the shared durable store and
// in-cluster config.
type leaseAuth struct {
	signers  []*lease.Signer
	store    *lease.Store
	resolver server.LeaseResolver
	jwks     json.RawMessage
	exch     *exchange.Service
	rest     *rest.Config
}

// buildAuth loads the lease keyset once and builds every consumer of
// it. Misconfiguration fails startup (fail-closed posture, mirroring
// buildInternal).
func buildAuth(log *slog.Logger, pg *outbox.Store) (*leaseAuth, error) {
	cur, err := os.ReadFile(os.Getenv("WFP_LEASE_KEY_CURRENT"))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", os.Getenv("WFP_LEASE_KEY_CURRENT"), err)
	}
	var prev []byte
	if p := os.Getenv("WFP_LEASE_KEY_PREVIOUS"); p != "" {
		if prev, err = os.ReadFile(p); err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
	}
	signers, err := lease.LoadKeys(cur, prev)
	if err != nil {
		return nil, err
	}
	for i, s := range signers {
		log.Info("lease signer loaded", "slot", i, "kid", s.KID)
	}
	restCfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("in-cluster config: %w (lease authn requires the API server)", err)
	}
	store := &lease.Store{Pool: pg.Pool}
	res, err := resolver.New(resolver.Options{Keys: lease.VerifyKeys(signers), Status: store})
	if err != nil {
		return nil, err
	}
	jwks, err := lease.JWKS(lease.VerifyKeys(signers))
	if err != nil {
		return nil, err
	}
	cs, err := kubernetes.NewForConfig(restCfg)
	if err != nil {
		return nil, err
	}
	exch, err := exchange.New(exchange.Config{
		Signers:      signers,
		Registry:     store,
		TokenReviews: cs.AuthenticationV1().TokenReviews(),
		// Tenancy stays nil: no source derives a principal's
		// session attribution (derived, never declared), so the SA
		// path authenticates then fails closed
		// with attribution-unavailable until the core contract lands.
		Tenancy:   nil,
		StudioSAs: envList("WFP_STUDIO_SAS"),
	})
	if err != nil {
		return nil, err
	}
	return &leaseAuth{signers: signers, store: store, resolver: res, jwks: jwks, exch: exch, rest: restCfg}, nil
}

// stubFetcher is the explicit WFP_GATE_URL-unset posture: no gate
// wired, so every lookup fails closed — never a best-effort allow.
type stubFetcher struct{}

func (stubFetcher) Fetch(_ context.Context, _ string) (*policy.Document, error) {
	return nil, errors.New("policy pull is not available in this build")
}

// buildInternal assembles the 9443 ConnectRPC listener (§5.8): mTLS
// with client-CA verification, /healthz outside the verified-peer
// wrapper, lease refresh behind it, plus the Core-mediated teardown
// admin surface (§5.5 OQ-studio-04: lease revoke + budget close).
// Leases are durable (§4.1) and cluster-local, so a cluster name and
// the in-cluster watcher are required — their absence is a startup
// failure, not a runtime degradation. The keyset and durable store
// arrive via the auth bundle.
func buildInternal(ctx context.Context, log *slog.Logger, polCache *policy.Cache, a *leaseAuth, runs *budget.RunBudgets) (*http.Server, error) {
	cluster := os.Getenv("WFP_CLUSTER_NAME")
	if cluster == "" {
		return nil, errors.New("WFP_CLUSTER_NAME is required for lease refresh (refs are cluster-qualified)")
	}
	dyn, err := dynamic.NewForConfig(a.rest)
	if err != nil {
		return nil, err
	}
	watcher := releases.New(ctx, dyn, cluster, func(ref string) {
		// Revocations must survive the request that triggered them.
		if n, err := a.store.RevokeByReleaseRef(context.WithoutCancel(ctx), ref); err != nil {
			log.Warn("lease revoke failed", "releaseRef", ref, "err", err)
		} else if n > 0 {
			log.Info("leases revoked", "releaseRef", ref, "rows", n)
		}
	})

	var allowedSAs []string
	if v := os.Getenv("WFP_INTERNAL_ALLOWED_SAS"); v != "" {
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				allowedSAs = append(allowedSAs, s)
			}
		}
	}
	svc, err := leaseapi.NewService(leaseapi.Config{
		Signers:  a.signers,
		Releases: watcher,
		Policy:   polCache,
		Leases:   a.store,
		// Attribution is derived from the compiled policy document;
		// with no wired pull client every
		// lookup fails closed and refresh denies at the attribution step.
		Metadata:   leaseapi.PolicyMetadata{Cache: polCache},
		AllowedSAs: allowedSAs,
		Log:        log,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	pattern, h := svc.Mount()
	mux.Handle(pattern, h)

	admin, err := leaseadmin.New(leaseadmin.Config{
		Revoker:    a.store,
		Runs:       runs,
		AllowedSAs: envList("WFP_ADMIN_ALLOWED_SAS"),
		Log:        log,
	})
	if err != nil {
		return nil, err
	}
	mux.HandleFunc("POST /v1/leases/revoke", admin.HandleRevoke())
	mux.HandleFunc("POST /v1/budgets/close", admin.HandleBudgetClose())

	tlsCfg, err := internalTLSConfig()
	if err != nil {
		return nil, err
	}
	return &http.Server{
		Addr:              ":" + envOr("INTERNAL_PORT", defaultInternalPrt),
		Handler:           mux,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}, nil
}

// internalTLSConfig requires the full mTLS triad: serving cert, key,
// and the client CA the peer allowlist authenticates against. 9443
// mints credentials — unlike 8443 there is no plaintext dev posture.
func internalTLSConfig() (*tls.Config, error) {
	certFile, keyFile := os.Getenv("WFP_INTERNAL_TLS_CERT"), os.Getenv("WFP_INTERNAL_TLS_KEY")
	caFile := os.Getenv("WFP_INTERNAL_CLIENT_CA")
	if certFile == "" || keyFile == "" || caFile == "" {
		return nil, errors.New("WFP_INTERNAL_TLS_CERT, WFP_INTERNAL_TLS_KEY, and WFP_INTERNAL_CLIENT_CA must all be set (9443 is mTLS-only)")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New(caFile + ": no certificates found")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		ClientAuth:   tls.VerifyClientCertIfGiven,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// openOutbox connects the durable store, applies migrations, and
// ensures the first partitions exist. Any failure is a startup failure
// (fail-closed, mirroring the lens ingest URL posture).
func openOutbox(ctx context.Context, log *slog.Logger) (*outbox.Store, error) {
	host := os.Getenv("WFP_PG_HOST")
	database := os.Getenv("WFP_PG_DATABASE")
	port := 5432
	if p := os.Getenv("WFP_PG_PORT"); p != "" {
		v, err := strconv.Atoi(p)
		if err != nil || v < 1 || v > 65535 {
			return nil, fmt.Errorf("WFP_PG_PORT %q is not a port", p)
		}
		port = v
	}
	st, err := outbox.New(ctx, host, uint16(port), database,
		os.Getenv("WFP_PG_USER"), os.Getenv("WFP_PG_PASSWORD"))
	if err != nil {
		return nil, err
	}
	if err := st.Migrate(ctx); err != nil {
		st.Close()
		return nil, err
	}
	if err := st.EnsurePartitions(ctx, time.Now()); err != nil {
		st.Close()
		return nil, err
	}
	log.Info("durable usage outbox enabled", "host", host, "database", database)
	return st, nil
}

// outboxMaintenance runs the retention + partition sweep (design:
// rows are purged once flushed and acknowledged, default 24 h; monthly
// partitions must exist before the month rolls over) and reclaims
// expired budget reservations.
func outboxMaintenance(ctx context.Context, st *outbox.Store, log *slog.Logger, budgets *budget.Engine) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := st.EnsurePartitions(ctx, time.Now()); err != nil {
				log.Warn("usage outbox partition sweep failed", "err", err)
			}
			if err := budgets.Sweep(ctx); err != nil {
				log.Warn("budget reservation sweep failed", "err", err)
			}
			n, err := st.Purge(ctx, time.Now().Add(-24*time.Hour))
			if err != nil {
				log.Warn("usage outbox purge failed", "err", err)
			} else if n > 0 {
				log.Info("usage outbox purged", "rows", n)
			}
			if n, err := st.PurgeIdempotency(ctx); err != nil {
				log.Warn("idempotency purge failed", "err", err)
			} else if n > 0 {
				log.Info("expired idempotency claims purged", "rows", n)
			}
		}
	}
}

func baseURLs() map[string]string {
	out := map[string]string{}
	for k, env := range map[string]string{
		adapter.ProviderAnthropic:   "WFP_ANTHROPIC_BASE_URL",
		adapter.ProviderOpenAI:      "WFP_OPENAI_BASE_URL",
		adapter.ProviderAzureOpenAI: "WFP_AZURE_BASE_URL",
	} {
		if v := os.Getenv(env); v != "" {
			out[k] = v
		}
	}
	return out
}

// policyProber verifies the policy-pull path is reachable and authorized.
type policyProber interface {
	Probe(ctx context.Context) error
}

// outboxPinger is the readiness seam for the durable gateway schema.
type outboxPinger interface {
	Ping(ctx context.Context) error
}

// readyzHandler reports readiness: at least one adapter compiled in,
// plus — when wired — the Gate policy-pull probe and the Postgres
// gateway-schema ping. A failing dependency fails closed (503).
func readyzHandler(log *slog.Logger, registry *adapter.Registry, pinger outboxPinger, probe policyProber) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if registry == nil || len(registry.Providers()) == 0 {
			log.Warn("readyz: no adapters registered")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("no adapters compiled in"))
			return
		}
		if probe != nil {
			if err := probe.Probe(ctx); err != nil {
				log.Warn("readyz: policy pull unreachable", "err", err)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("policy pull unreachable"))
				return
			}
		}
		if pinger != nil {
			if err := pinger.Ping(ctx); err != nil {
				log.Warn("readyz: gateway schema store unreachable", "err", err)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte("outbox unreachable"))
				return
			}
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}
}

func opsServer(log *slog.Logger, pg *outbox.Store, meter *metering.Emitter, lensSink *lens.Sink, registry *adapter.Registry, probe policyProber, budgets *budget.Engine) (*http.Server, error) {
	opsAddr := ":" + envOr("OPS_PORT", envOr("PORT", defaultOpsPort))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	var pinger outboxPinger
	if pg != nil {
		pinger = pg
	}
	mux.HandleFunc("GET /readyz", readyzHandler(log, registry, pinger, probe))
	// §9 ops surface: the emitter counters plus, when wired, the durable
	// outbox backlog, Lens reject count, and budget counters. The backlog
	// gauge reports the last good scrape value if the count query fails
	// mid-outage — a scrape-time DB error must not fabricate a healthy zero.
	var sources metrics.Sources
	sources.FlushErrs = meter.FlushErrs
	sources.EmitErrs = meter.EmitErrs
	sources.Scrubbed = meter.Scrubbed
	if lensSink != nil {
		sources.Rejected = lensSink.Rejected
	}
	if budgets != nil {
		sources.BudgetReservations = budgets.AcceptedReservations
		sources.BudgetDegraded = budgets.DegradedReservations
		sources.BudgetDeniedExceeded = budgets.DeniedExceeded
		sources.BudgetDeniedUnavailable = budgets.DeniedUnavailable
		sources.BudgetDeniedRateLimited = budgets.DeniedRateLimited
		sources.BudgetPersistReserveErrs = budgets.PersistReserveErrors
		sources.BudgetPersistReconcileErrs = budgets.PersistReconcileErrors
		sources.BudgetPersistReleaseErrs = budgets.PersistReleaseErrors
	}
	if pg != nil {
		var lastBacklog atomic.Int64 // scrapes run concurrently
		sources.Backlog = func() int64 {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if n, err := pg.Backlog(ctx); err == nil {
				lastBacklog.Store(n)
			}
			return lastBacklog.Load()
		}
	}
	mux.Handle("GET /metrics", metrics.Handler(sources))
	return &http.Server{
		Addr:              opsAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}, nil
}

func tlsConfigFromEnv(certEnv, keyEnv string) (*tls.Config, error) {
	certFile, keyFile := os.Getenv(certEnv), os.Getenv(keyEnv)
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New(certEnv + " and " + keyEnv + " must be set together")
	}
	if certFile == "" {
		return nil, nil
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// envList parses a comma-separated env into a string slice (empty
// entries dropped); unset or empty takes the caller's default (nil).
func envList(key string) []string {
	v := os.Getenv(key)
	if v == "" {
		return nil
	}
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// envBool parses a boolean env; unset or unparsable takes the fallback.
func envBool(key string, fallback bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return fallback
}

// envInt parses an integer env; unset or unparsable takes the fallback.
func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

// envInt64 parses a 64-bit integer env; unset or unparsable takes the
// fallback (budget caps ride int64 — the same width as the wire).
func envInt64(key string, fallback int64) int64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return fallback
}
