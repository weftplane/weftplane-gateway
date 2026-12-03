// Package lens delivers scrubbed usage-v1 batches to the Lens ingest
// API — the C8→C9 seam (design-gateway §5.5, design-lens §5.1).
//
// The payload is the frozen C9 contract verbatim: a bare JSON array of
// metering.Record POSTed to /v1/ingest/usage (records self-carry
// usage_schema_version — no envelope). Lens answers 202 with
// {"accepted":n,"rejected":[{index,reason}]}: per-record rejects are
// TERMINAL — logged, counted, dropped, never retried — so a poison
// record can never requeue the batch. Any non-2xx requeues the whole
// batch via the emitter's outbox (zero-loss regardless of Lens
// readiness, plan risk 2; Lens dedups on canonical-record hash, so a
// crash-between-ack-and-mark retry is a no-op there). Non-2xx bodies
// are summarized by status only, never echoed.
package lens

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/weftplane/weftplane-gateway/internal/metering"
)

// postTimeout bounds each delivery so a slow Lens cannot stall the
// emitter's flush loop (the emitter retries on its next tick).
const postTimeout = 10 * time.Second

// ackLimit bounds the 202 ack body read — the ack is an index/reason
// list, never record-sized.
const ackLimit = 1 << 20

// ingestPath is the canonical Lens ingest endpoint. A configured URL
// with no path (bare host:port — an easy chart-values slip) defaults to
// it; an explicit path is used verbatim.
const ingestPath = "/v1/ingest/usage"

// Options configures the ingest sink.
type Options struct {
	// URL is the Lens ingest endpoint — POST /v1/ingest/usage (chart:
	// lens.ingestURL → WFP_LENS_INGEST_URL). A pathless URL (bare
	// host:port) defaults to the canonical ingest path; an explicit
	// path is honored verbatim. Required; the caller keeps the
	// debug-log sink when unset.
	URL string
	// Token is the per-cluster ingest token (design-lens §7.1; chart:
	// lens.ingestTokenSecret → WFP_LENS_INGEST_TOKEN). Optional in
	// v0.x — the T0 dev profile permits a shared token, and Lens may
	// run network-policy-only auth in dev.
	Token string
	// Timeout bounds a single POST; zero takes postTimeout (tests).
	Timeout time.Duration
	// Log receives per-record terminal-reject warnings; nil disables.
	Log *slog.Logger
}

// redactUserinfo masks embedded credentials before a URL reaches an
// error or log — a rejected URL can still be carrying a secret. TOTAL
// over malformed input: any '@' before the first post-scheme '/'
// introduces userinfo, scheme or not (the paste-slip
// "tok@https://host" carries the secret before the scheme), and the
// mask runs to the last such '@' so "a@b@host" leaks no prefix either.
func redactUserinfo(raw string) string {
	authEnd := 0
	if i := strings.Index(raw, "://"); i >= 0 {
		authEnd = i + 3
	}
	for authEnd < len(raw) && raw[authEnd] != '/' {
		authEnd++
	}
	last := strings.LastIndexByte(raw[:authEnd], '@')
	if last < 0 {
		return raw
	}
	if i := strings.Index(raw, "://"); i >= 0 && last > i {
		// Secret inside a well-formed scheme's authority: keep the scheme.
		return raw[:i+3] + "***" + raw[last:]
	}
	return "***" + raw[last:]
}

// redactURLError unwraps a *url.Error so the raw URL embedded in its
// text is redacted before the error reaches a log or response — Go
// renders that URL verbatim inside the error message.
func redactURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%s %q: %w", ue.Op, redactUserinfo(ue.URL), ue.Err)
	}
	return err
}

// Sink is a metering.Sink that POSTs usage-v1 batches to Lens.
type Sink struct {
	url      string
	token    string
	timeout  time.Duration
	log      *slog.Logger
	client   *http.Client
	rejected atomic.Int64
}

// New builds a sink. The client carries no global timeout — each POST
// is bounded by the send timeout inside Send. A redirect is treated as
// a non-2xx final response (never followed — the scrubbed payload and
// bearer token must stay on the configured endpoint).
func New(o Options) (*Sink, error) {
	if !strings.HasPrefix(o.URL, "http://") && !strings.HasPrefix(o.URL, "https://") {
		return nil, fmt.Errorf("lens ingest: URL must start with http:// or https://, got %q", redactUserinfo(o.URL))
	}
	u, err := url.Parse(o.URL)
	if err != nil {
		return nil, fmt.Errorf("lens ingest: URL %q: %w", redactUserinfo(o.URL), redactURLError(err))
	}
	// A credentialed URL is never valid — auth is header-only (the token
	// option) — and embedded userinfo is a secret-echo hazard (URLs leak
	// through config dumps and error paths). Fail the build of the sink,
	// never redact-and-continue.
	if u.User != nil {
		return nil, fmt.Errorf("lens ingest: URL must not carry embedded credentials (user:pass@host); use the token option")
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = ingestPath
	}
	t := o.Timeout
	if t <= 0 {
		t = postTimeout
	}
	return &Sink{url: u.String(), token: o.Token, timeout: t, log: o.Log, client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Rejected returns the terminal per-record reject count (the
// lens_ingest_rejects metric source).
func (s *Sink) Rejected() int64 { return s.rejected.Load() }

// Send delivers one batch (implements metering.Sink).
func (s *Sink) Send(ctx context.Context, batch []metering.Record) error {
	if len(batch) == 0 {
		return nil
	}
	body, err := json.Marshal(batch)
	if err != nil {
		return fmt.Errorf("lens ingest: marshal batch: %w", err)
	}
	pctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("lens ingest: %w", redactURLError(err))
	}
	req.Header.Set("Content-Type", "application/json")
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("lens ingest: %w", redactURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("lens ingest: status %d", resp.StatusCode)
	}
	s.dropRejects(batch, resp.Body)
	return nil
}

// dropRejects applies the ack's terminal rejections (C9 handoff): the
// batch as a whole is durably accepted (2xx), so rejects are counted
// and dropped — never requeued. A malformed ack body is ignored: 2xx
// is the durable-accept contract.
func (s *Sink) dropRejects(batch []metering.Record, body io.Reader) {
	raw, err := io.ReadAll(io.LimitReader(body, ackLimit))
	if err != nil {
		return
	}
	var ack struct {
		Accepted int `json:"accepted"`
		Rejected []struct {
			Index  int    `json:"index"`
			Reason string `json:"reason"`
		} `json:"rejected"`
	}
	if json.Unmarshal(raw, &ack) != nil {
		return
	}
	for _, r := range ack.Rejected {
		s.rejected.Add(1)
		if s.log == nil {
			continue
		}
		if r.Index < 0 || r.Index >= len(batch) {
			// Receiver contract violation — keep it loud, never panic.
			s.log.Warn("lens ingest: reject index out of range", "index", r.Index)
			continue
		}
		s.log.Warn("lens ingest: record terminally rejected",
			"index", r.Index, "reason", r.Reason, "request_id", batch[r.Index].RequestID)
	}
}
