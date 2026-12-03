package lens

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/metering"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func sampleBatch(n int) []metering.Record {
	out := make([]metering.Record, n)
	for i := range out {
		out[i] = metering.Record{
			UsageSchemaVersion: metering.UsageSchemaVersion,
			Time:               time.Now().UTC(),
			RequestID:          "req-1",
			Class:              metering.ClassModel,
			WorkspaceID:        "ws",
			Release:            metering.ReleaseRef{Cluster: "c", Namespace: "ns", Name: "rel", Digest: "sha256:d"},
			Provider:           "openai",
			Model:              "m-a",
			TokensIn:           10,
			TokensOut:          5,
			UsageSource:        "provider-reported",
			Enforcement:        metering.Enforcement{Mode: "gateway"},
		}
	}
	return out
}

func TestSendPostsUsageV1Array(t *testing.T) {
	var gotCT, gotAuth, gotPath string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		b, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		gotBody = b
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := New(Options{URL: srv.URL, Token: "tok-1"})
	if err != nil {
		t.Fatal(err)
	}
	err = sink.Send(context.Background(), sampleBatch(2))
	if err != nil {
		t.Fatalf("send: %v", err)
	}
	if gotCT != "application/json" || gotAuth != "Bearer tok-1" {
		t.Errorf("headers = %q %q", gotCT, gotAuth)
	}
	if gotPath == "" {
		t.Errorf("no request reached the server")
	}
	var decoded []map[string]any
	if err := json.Unmarshal(gotBody, &decoded); err != nil {
		t.Fatalf("body is not a JSON array: %s", gotBody)
	}
	if len(decoded) != 2 {
		t.Fatalf("records = %d, want 2", len(decoded))
	}
	if decoded[0]["usage_schema_version"] != float64(metering.UsageSchemaVersion) {
		t.Errorf("schema version missing: %v", decoded[0])
	}
}

func TestSendOmitsAuthWhenNoToken(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := New(Options{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), sampleBatch(1)); err != nil {
		t.Fatalf("send: %v", err)
	}
	if gotAuth != "" {
		t.Errorf("unexpected Authorization header: %q", gotAuth)
	}
}

func TestSendRejectsNon2xx(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusUnauthorized} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
		}))
		sink, err := New(Options{URL: srv.URL})
		if err != nil {
			t.Fatal(err)
		}
		err = sink.Send(context.Background(), sampleBatch(1))
		srv.Close()
		if err == nil {
			t.Errorf("status %d: want error", status)
		}
	}
}

func TestSendEmptyBatchIsNoop(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := New(Options{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), nil); err != nil {
		t.Fatalf("send: %v", err)
	}
	if called {
		t.Errorf("empty batch must not hit the wire")
	}
}

func TestSend202TerminalRejectsAreDropped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":1,"rejected":[{"index":1,"reason":"schema"}]}`))
	}))
	defer srv.Close()

	sink, err := New(Options{URL: srv.URL, Log: testLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), sampleBatch(2)); err != nil {
		t.Fatalf("202 with per-record rejects must not fail the batch: %v", err)
	}
	if got := sink.Rejected(); got != 1 {
		t.Errorf("rejected = %d, want 1", got)
	}
}

func TestSendRejectIndexOutOfRangeIsLoud(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"accepted":0,"rejected":[{"index":9,"reason":"schema"}]}`))
	}))
	defer srv.Close()

	sink, err := New(Options{URL: srv.URL, Log: testLogger()})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), sampleBatch(1)); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got := sink.Rejected(); got != 1 {
		t.Errorf("rejected = %d, want 1 (counted even when out of range)", got)
	}
}

func TestSendMalformedAckStillAccepted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`not-json`))
	}))
	defer srv.Close()

	sink, err := New(Options{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), sampleBatch(1)); err != nil {
		t.Fatalf("send: %v", err)
	}
	if got := sink.Rejected(); got != 0 {
		t.Errorf("rejected = %d, want 0", got)
	}
}

func TestNewRejectsSchemelessURL(t *testing.T) {
	if _, err := New(Options{URL: "lens-ingest.weftplane-system.svc:443"}); err == nil {
		t.Fatalf("schemeless URL must fail at construction, not on every flush")
	}
}

func TestNewRejectsEmbeddedCredentials(t *testing.T) {
	// A credentialed URL is never valid — auth is header-only — and
	// embedded userinfo is a secret-echo hazard, so it fails the sink
	// build outright (reject, not redact).
	if _, err := New(Options{URL: "https://ingest:sup3r-s3cret@lens.svc:4318/v1/ingest/usage"}); err == nil {
		t.Fatal("userinfo URL must fail at construction")
	}
}

func TestNewErrorsNeverEchoUserinfoSecrets(t *testing.T) {
	// Rejection paths that echo the URL (bad scheme, unparseable) must
	// still mask embedded credentials.
	_, err := New(Options{URL: "ftp://ingest:sup3r-s3cret@lens.svc:4318"})
	if err == nil {
		t.Fatal("bad scheme must fail")
	}
	if strings.Contains(err.Error(), "sup3r-s3cret") {
		t.Fatalf("secret echoed in scheme error: %s", err)
	}
	if !strings.Contains(err.Error(), "***") {
		t.Errorf("redaction missing: %s", err)
	}
}

func TestNewDefaultsPathlessURLToIngestPath(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// A bare host:port (the easy chart-values slip) must land on the
	// canonical ingest path, never on / — a 404 there is a silent
	// permanent flush failure.
	sink, err := New(Options{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), sampleBatch(1)); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/ingest/usage" {
		t.Errorf("pathless URL posted to %q, want /v1/ingest/usage", gotPath)
	}
}

func TestNewKeepsExplicitPathVerbatim(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	sink, err := New(Options{URL: srv.URL + "/gateway/ingest"})
	if err != nil {
		t.Fatal(err)
	}
	if err := sink.Send(context.Background(), sampleBatch(1)); err != nil {
		t.Fatal(err)
	}
	if gotPath != "/gateway/ingest" {
		t.Errorf("explicit path rewritten to %q", gotPath)
	}
}

func TestSendBoundedByTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)

	sink, err := New(Options{URL: srv.URL, Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	err = sink.Send(context.Background(), sampleBatch(1))
	if err == nil {
		t.Fatalf("stalled delivery must error, not block")
	}
}

func TestNewSchemelessCredentialedURLErrorMasksSecret(t *testing.T) {
	// LOW-A: the schemeless values-slip form still carries a secret
	// before the first '@' — the echo must mask it.
	_, err := New(Options{URL: "ingest:sup3r-s3cret@lens.svc:4318"})
	if err == nil {
		t.Fatal("schemeless URL must fail")
	}
	if strings.Contains(err.Error(), "sup3r-s3cret") {
		t.Fatalf("secret echoed in schemeless error: %s", err)
	}
	if !strings.Contains(err.Error(), "***") {
		t.Errorf("redaction missing: %s", err)
	}
}

func TestRedactUserinfo(t *testing.T) {
	// Regression pins for every shape surfaced across the three review
	// rounds: well-formed userinfo, schemeless slips, paste-slips that
	// put the secret before the scheme, stacked '@'s, and the path
	// '@' that must survive (it is past the authority).
	cases := []struct{ name, in, want string }{
		{"clean", "https://lens.svc:4318/v1/ingest/usage", "https://lens.svc:4318/v1/ingest/usage"},
		{"userinfo", "https://ingest:sup3r-s3cret@lens.svc:4318/v1/ingest/usage", "https://***@lens.svc:4318/v1/ingest/usage"},
		{"userinfo-no-path", "https://ingest:sup3r-s3cret@lens.svc:4318", "https://***@lens.svc:4318"},
		{"non-http-scheme", "ftp://ingest:sup3r-s3cret@lens.svc:4318", "ftp://***@lens.svc:4318"},
		{"schemeless", "ingest:sup3r-s3cret@lens.svc:4318", "***@lens.svc:4318"},
		{"secret-before-scheme", "tok@https://lens.svc:4318/v1/ingest/usage", "***@https://lens.svc:4318/v1/ingest/usage"},
		{"secret-before-scheme-no-path", "tok@https://lens.svc:4318", "***@https://lens.svc:4318"},
		{"stacked-at-before-scheme", "a@b@https://h/x", "***@https://h/x"},
		{"stacked-at-in-authority", "https://a@b@h/x", "https://***@h/x"},
		{"path-at-preserved", "https://lens.svc/x@y", "https://lens.svc/x@y"},
		{"no-at", "https://lens.svc:4318", "https://lens.svc:4318"},
		{"empty", "", ""},
	}
	for _, tc := range cases {
		if got := redactUserinfo(tc.in); got != tc.want {
			t.Errorf("%s: redactUserinfo(%q) = %q, want %q", tc.name, tc.in, got, tc.want)
		}
	}
}

func TestNewParseFailingCredentialedURLMasksSecret(t *testing.T) {
	// LOW (delta round): url.Parse errors embed the raw URL in their
	// text — a credentialed URL that fails parsing must not leak
	// through the %w chain either.
	_, err := New(Options{URL: "https://ingest:sup3r-s3cret@lens.svc:4318/%zz"})
	if err == nil {
		t.Fatal("parse-failing URL must fail")
	}
	if strings.Contains(err.Error(), "sup3r-s3cret") {
		t.Fatalf("secret echoed through url.Error: %s", err)
	}
	if !strings.Contains(err.Error(), "***") {
		t.Errorf("redaction missing: %s", err)
	}
}

func TestRedactURLError(t *testing.T) {
	_, perr := url.Parse("https://ingest:sup3r-s3cret@lens.svc:4318/%zz")
	if perr == nil {
		t.Fatal("expected parse failure")
	}
	redacted := redactURLError(perr)
	if strings.Contains(redacted.Error(), "sup3r-s3cret") {
		t.Fatalf("secret survived unwrap: %s", redacted)
	}
	if !strings.Contains(redacted.Error(), "***") {
		t.Errorf("redaction missing: %s", redacted)
	}
	plain := errors.New("plain failure")
	if got := redactURLError(plain); got != plain {
		t.Errorf("non-url.Error must pass through unchanged, got %v", got)
	}
}
