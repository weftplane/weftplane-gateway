// Package policyrpclient pulls compiled wfpolicy/v1 documents from
// Gate's RuntimePolicyService (design-gate §5.9) over the
// internal mTLS surface. It is the policy.Fetcher seam behind
// policy.Cache: cadence belongs to the cache (MaxStaleness 30s re-pull,
// NegativeTTL 10s negative caching), so this client holds no state and
// performs one Get per call. Authn is the gateway's own service
// identity — a client leaf whose principal the gate allowlists
// byte-exactly (GATE_POLICY_CLIENTS) — never lease identity.
package policyrpclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"

	gatev1 "github.com/weftplane/weftplane-gateway/internal/gatev1"
	gatev1connect "github.com/weftplane/weftplane-gateway/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-gateway/internal/policy"
)

// fetchTimeout bounds one Get on the hot path: the cache re-pulls
// inside inference, so a hung gate must deny promptly rather than
// stall the request (fail-closed includes latency).
const fetchTimeout = 5 * time.Second

// maxResponseBytes bounds one Get: connect's WithReadMaxBytes applies
// it to the wire read AND the decompressed stream, so gzip cannot
// inflate past the cap (compressionPool.Decompress → CodeResourceExhausted);
// cappedTransport additionally bounds the raw body pre-decode.
// Compiled documents are KBs; the cap matches core's 1 MiB envelope quota.
const maxResponseBytes = 1 << 20

// Config is the pull wiring. All fields are required — a client
// without its identity is refused by the gate (fail-closed startup,
// mirroring internalTLSConfig).
type Config struct {
	// URL is the gate's Connect base URL, e.g.
	// https://gate.weftplane-system.svc:9443.
	URL string
	// ClientCert/ClientKey are the PEM paths of the gateway's client
	// leaf: CN-only, CN=sa/gateway — the gate's peerctx returns the
	// first URI SAN else the CN, so a spiffe-URI leaf would require the
	// gate's allowlist value to carry the full URI string.
	ClientCert string
	ClientKey  string
	// CA is the PEM path of the CA verifying the gate's serving cert.
	CA string
}

// Client implements policy.Fetcher against the gate.
type Client struct {
	rpc gatev1connect.RuntimePolicyServiceClient
}

// New builds the mTLS client. Misconfiguration fails startup.
func New(cfg Config) (*Client, error) {
	if cfg.URL == "" {
		return nil, errors.New("policyrpclient: URL is required")
	}
	if cfg.ClientCert == "" || cfg.ClientKey == "" || cfg.CA == "" {
		return nil, errors.New("policyrpclient: ClientCert, ClientKey and CA must all be set (the gate's 9443 is mTLS-only)")
	}
	cert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		return nil, fmt.Errorf("policyrpclient: load client cert: %w", err)
	}
	caPEM, err := os.ReadFile(cfg.CA)
	if err != nil {
		return nil, fmt.Errorf("policyrpclient: read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("policyrpclient: " + cfg.CA + ": no certificates found")
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{cert},
			RootCAs:      pool,
			MinVersion:   tls.VersionTLS12,
		},
	}
	hc := &http.Client{
		Transport: &cappedTransport{rt: transport, max: maxResponseBytes},
		Timeout:   fetchTimeout,
	}
	return newWithRPC(hc, cfg.URL), nil
}

// newWithRPC builds the Connect client with the production option set;
// it is also the test injection seam (a plain-HTTP httptest server
// stands in for the TLS gate). Keep the read cap HERE, not in New —
// a seam that bypasses it would test a client we never ship.
func newWithRPC(hc connect.HTTPClient, url string) *Client {
	return &Client{rpc: gatev1connect.NewRuntimePolicyServiceClient(hc, url, connect.WithReadMaxBytes(maxResponseBytes))}
}

// Fetch implements policy.Fetcher: one Get per call. The gate's
// response is consumed whole or not at all — schema bound, JSON
// decoded, then re-validated against the requested digest so a
// document compiled for another release can never attach here, even if
// a future consumer bypasses the cache.
func (c *Client) Fetch(ctx context.Context, releaseDigest string) (*policy.Document, error) {
	if releaseDigest == "" {
		return nil, errors.New("policyrpclient: empty release digest")
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	resp, err := c.rpc.Get(ctx, connect.NewRequest(&gatev1.RuntimePolicyGetRequest{ReleaseDigest: releaseDigest}))
	if err != nil {
		return nil, fmt.Errorf("policyrpclient: get: %w", err)
	}
	if resp.Msg.GetSchema() != policy.SchemaVersion {
		return nil, fmt.Errorf("policyrpclient: response schema %q, want %q", resp.Msg.GetSchema(), policy.SchemaVersion)
	}
	var doc policy.Document
	if err := json.Unmarshal(resp.Msg.GetDocument(), &doc); err != nil {
		return nil, fmt.Errorf("policyrpclient: decode document: %w", err)
	}
	if err := doc.Validate(releaseDigest); err != nil {
		return nil, fmt.Errorf("policyrpclient: document rejected: %w", err)
	}
	return &doc, nil
}

// Probe verifies the policy pull path is reachable and authorized: a Get
// with a sentinel digest answers NotFound on a healthy gate. Any other
// error fails readiness closed.
func (c *Client) Probe(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	_, err := c.rpc.Get(ctx, connect.NewRequest(&gatev1.RuntimePolicyGetRequest{
		ReleaseDigest: "sha256:" + strings.Repeat("0", 64),
	}))
	if err == nil || connect.CodeOf(err) == connect.CodeNotFound {
		return nil
	}
	return fmt.Errorf("policyrpclient: probe: %w", err)
}

// cappedTransport bounds the response body read before Connect decodes
// it (Connect buffers the full message; the cap is the only pre-decode
// defense).
type cappedTransport struct {
	rt  http.RoundTripper
	max int64
}

func (t *cappedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.rt.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		resp.Body = &limitedBody{ReadCloser: resp.Body, remaining: t.max}
	}
	return resp, nil
}

type limitedBody struct {
	io.ReadCloser
	remaining int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		return 0, errors.New("policyrpclient: response exceeds cap")
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.ReadCloser.Read(p)
	b.remaining -= int64(n)
	return n, err
}
