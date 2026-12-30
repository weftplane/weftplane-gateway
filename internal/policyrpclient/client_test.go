package policyrpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"

	gatev1 "github.com/weftplane/weftplane-gateway/internal/gatev1"
	gatev1connect "github.com/weftplane/weftplane-gateway/internal/gatev1/gatev1connect"
	"github.com/weftplane/weftplane-gateway/internal/policy"
)

// handlerStub serves a stored document verbatim through the generated
// handler: a stored digest differing from the requested one IS the
// mis-route under test.
type handlerStub struct {
	doc      atomic.Value // *policy.Document
	schema   atomic.Value // string; empty = policy.SchemaVersion
	notFound atomic.Bool
}

func (h *handlerStub) Get(_ context.Context, req *connect.Request[gatev1.RuntimePolicyGetRequest]) (*connect.Response[gatev1.RuntimePolicyGetResponse], error) {
	if h.notFound.Load() {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("no compiled document"))
	}
	d := h.doc.Load().(*policy.Document)
	b, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	schema := h.schema.Load()
	if schema == nil || schema.(string) == "" {
		schema = policy.SchemaVersion
	}
	return connect.NewResponse(&gatev1.RuntimePolicyGetResponse{Schema: schema.(string), Document: b}), nil
}

func docFor(digest string) *policy.Document {
	return &policy.Document{Schema: policy.SchemaVersion, ReleaseRef: "ns/rel", ReleaseDigest: digest}
}

// wireStub mounts the generated handler (the vendored pair, both ends)
// and returns a client over plain HTTP.
func wireStub(t *testing.T, h *handlerStub) *Client {
	t.Helper()
	pattern, handler := gatev1connect.NewRuntimePolicyServiceHandler(h)
	mux := http.NewServeMux()
	mux.Handle(pattern, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return newWithRPC(srv.Client(), srv.URL)
}

func TestFetchRoundtrip(t *testing.T) {
	h := &handlerStub{}
	h.doc.Store(docFor("sha256:aaaa"))
	cl := wireStub(t, h)
	doc, err := cl.Fetch(context.Background(), "sha256:aaaa")
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if doc.ReleaseDigest != "sha256:aaaa" || doc.ReleaseRef != "ns/rel" {
		t.Fatalf("wrong doc: %+v", doc)
	}
}

func TestFetchMisroutedDocumentRefused(t *testing.T) {
	h := &handlerStub{}
	h.doc.Store(docFor("sha256:bbbb"))
	cl := wireStub(t, h)
	if _, err := cl.Fetch(context.Background(), "sha256:aaaa"); err == nil {
		t.Fatal("document compiled for another digest must be refused")
	}
}

func TestFetchSchemaMismatchRefused(t *testing.T) {
	h := &handlerStub{}
	h.doc.Store(docFor("sha256:aaaa"))
	h.schema.Store("other/v1")
	cl := wireStub(t, h)
	if _, err := cl.Fetch(context.Background(), "sha256:aaaa"); err == nil {
		t.Fatal("schema mismatch must be refused")
	}
}

func TestFetchNotFoundRefused(t *testing.T) {
	h := &handlerStub{}
	h.notFound.Store(true)
	cl := wireStub(t, h)
	if _, err := cl.Fetch(context.Background(), "sha256:aaaa"); err == nil {
		t.Fatal("CodeNotFound must be refused (negative-cache input)")
	}
}

func TestFetchEmptyDigestRefused(t *testing.T) {
	cl := &Client{}
	if _, err := cl.Fetch(context.Background(), ""); err == nil {
		t.Fatal("empty digest must be refused before any call")
	}
}

// TestMisrouteDeniedThroughCache is the integrity pin: a document
// compiled for digest X must be denied when pulled for digest Y, and
// the denial must ride the real client path (client → policy.Cache),
// negative-cached, and recover only after the negative TTL.
func TestMisrouteDeniedThroughCache(t *testing.T) {
	h := &handlerStub{}
	h.doc.Store(docFor("sha256:bbbb")) // mis-routed for aaaa
	cl := wireStub(t, h)
	cache := policy.NewCache(cl)

	var nowNano atomic.Int64
	nowNano.Store(time.Now().UnixNano())
	cache.SetClock(func() time.Time { return time.Unix(0, nowNano.Load()) })

	if _, err := cache.Get(context.Background(), "sha256:aaaa"); !errors.Is(err, policy.ErrUnavailable) {
		t.Fatalf("mis-routed pull must deny policy-unavailable, got %v", err)
	}

	// The server now serves correctly, but the miss is remembered for
	// the negative TTL.
	h.doc.Store(docFor("sha256:aaaa"))
	nowNano.Store(time.Now().Add(5 * time.Second).UnixNano())
	if _, err := cache.Get(context.Background(), "sha256:aaaa"); !errors.Is(err, policy.ErrUnavailable) {
		t.Fatalf("miss must stay negative-cached within TTL, got %v", err)
	}

	nowNano.Store(time.Now().Add(11 * time.Second).UnixNano())
	doc, err := cache.Get(context.Background(), "sha256:aaaa")
	if err != nil {
		t.Fatalf("post-TTL re-pull must succeed: %v", err)
	}
	if doc.ReleaseDigest != "sha256:aaaa" {
		t.Fatalf("wrong doc bound: %+v", doc)
	}
}

// staticRT stands in for the network: one fixed body, no compression.
type staticRT struct{ body []byte }

func (s staticRT) RoundTrip(*http.Request) (*http.Response, error) {
	return &http.Response{Body: io.NopCloser(bytes.NewReader(s.body))}, nil
}

// TestCappedTransportFires pins the pre-decode defense at the
// transport layer (a connect-level pin would be defeated by gzip:
// compressible payloads shrink past the cap in transit).
func TestCappedTransportFires(t *testing.T) {
	rt := &cappedTransport{rt: staticRT{body: make([]byte, maxResponseBytes+1)}, max: maxResponseBytes}
	resp, err := rt.RoundTrip(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err == nil || !strings.Contains(err.Error(), "exceeds cap") {
		t.Fatalf("cap must fire: %v", err)
	}
	rt = &cappedTransport{rt: staticRT{body: []byte("ok")}, max: maxResponseBytes}
	resp, err = rt.RoundTrip(nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(resp.Body); err != nil || string(b) != "ok" {
		t.Fatalf("under-cap body must read through: %q %v", b, err)
	}
}

func TestNewConfigValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("URL is required")
	}
	if _, err := New(Config{URL: "https://gate:9443"}); err == nil {
		t.Fatal("identity triad is required")
	}
	if _, err := New(Config{URL: "https://gate:9443", ClientCert: "/nope", ClientKey: "/nope", CA: "/nope"}); err == nil {
		t.Fatal("bad paths must fail startup")
	}
}

// TestGzipBombCapped pins the decompressed-stream cap: a highly
// compressible over-cap document rides a sub-cap wire body through
// cappedTransport, so only connect's WithReadMaxBytes (applied to the
// DECOMPRESSED stream) stops it. Mutation check: removing the
// WithReadMaxBytes option makes this test fail — the bomb is then
// accepted in full (valid proto, valid JSON, matching digest).
func TestGzipBombCapped(t *testing.T) {
	h := &handlerStub{}
	h.doc.Store(&policy.Document{
		Schema:        policy.SchemaVersion,
		ReleaseRef:    strings.Repeat("a", 8<<20),
		ReleaseDigest: "sha256:aaaa",
	})
	cl := wireStub(t, h)
	_, err := cl.Fetch(context.Background(), "sha256:aaaa")
	if connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("want CodeResourceExhausted on decompressed over-cap body, got %v", err)
	}
}

type probeErrHandler struct{ code connect.Code }

func (h probeErrHandler) Get(context.Context, *connect.Request[gatev1.RuntimePolicyGetRequest]) (*connect.Response[gatev1.RuntimePolicyGetResponse], error) {
	return nil, connect.NewError(h.code, errors.New("probe failure"))
}

func wireProbeHandler(t *testing.T, svc gatev1connect.RuntimePolicyServiceHandler) *Client {
	t.Helper()
	pattern, handler := gatev1connect.NewRuntimePolicyServiceHandler(svc)
	mux := http.NewServeMux()
	mux.Handle(pattern, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return newWithRPC(srv.Client(), srv.URL)
}

func TestProbeHealthyOnNotFound(t *testing.T) {
	h := &handlerStub{}
	h.notFound.Store(true)
	if err := wireStub(t, h).Probe(context.Background()); err != nil {
		t.Fatalf("healthy gate (NotFound on sentinel digest) = %v", err)
	}
}

func TestProbeFailsClosedOnRPCError(t *testing.T) {
	for _, code := range []connect.Code{connect.CodePermissionDenied, connect.CodeUnavailable, connect.CodeInternal} {
		if err := wireProbeHandler(t, probeErrHandler{code}).Probe(context.Background()); err == nil {
			t.Errorf("probe error code %v was treated as healthy", code)
		}
	}
}
