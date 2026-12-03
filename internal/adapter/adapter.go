// Package adapter defines the provider abstraction behind the Gateway's
// model-routing surface (docs/design-gateway.md §5.2).
//
// Three providers ship compiled-in: Anthropic, OpenAI, and
// Azure OpenAI (registered by name — adding a
// provider is additive and does not change C8's surface). The Gateway does
// not interpret model payloads beyond usage extraction, redaction
// scanning, and the mechanical cross-shape translation failover needs:
// when a failover candidate speaks a different wire format, the request is
// translated through [NeutralRequest]; features the translator cannot
// express make the candidate ineligible (recorded, fail closed) — fields
// are never silently dropped.
//
// Provider API keys are resolved per request from the vault reader (§7.2)
// and injected at dial time; adapters never receive key material from
// request input and never log or emit it.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Provider name constants (the C8 routing surface's provider set, §5.2).
const (
	ProviderAnthropic   = "anthropic"
	ProviderOpenAI      = "openai"
	ProviderAzureOpenAI = "azure-openai"
)

// Capabilities reports what an adapter supports (§5.2: streaming, tool-use,
// vision, count-tokens, usage-in-stream). Failover eligibility and
// readiness checks consult these.
type Capabilities struct {
	Streaming     bool
	ToolUse       bool
	Vision        bool
	CountTokens   bool
	UsageInStream bool
}

// UsageSource distinguishes provider-reported usage (the metering truth)
// from a local estimate (flagged fallback, §3.4).
type UsageSource string

const (
	UsageProviderReported UsageSource = "provider-reported"
	UsageEstimated        UsageSource = "estimated"
)

// Usage is the provider-reported token consumption of one attempt (§5.2
// ParseUsage: tokens in/out, cache tokens, provider request id).
type Usage struct {
	TokensIn          int64
	TokensOut         int64
	CacheReadTokens   int64
	CacheWriteTokens  int64
	ProviderRequestID string
	Source            UsageSource
}

// ModelRef identifies the model a candidate routes to.
type ModelRef struct {
	Provider string
	Model    string
	Region   string
}

// PriceTable is one versioned row of the cost basis (§5.5; the bundled
// tables ship compiled-in — the math is provider-specific and lives
// with the adapters). Prices are integer micros per 1M tokens.
type PriceTable struct {
	Version             int
	Currency            string
	InputMicrosPerMTok  int64
	OutputMicrosPerMTok int64
	// CacheReadMicrosPerMTok / CacheWriteMicrosPerMTok price the cache
	// token classes where the provider distinguishes them; zero means
	// cache tokens price at the input rate.
	CacheReadMicrosPerMTok  int64
	CacheWriteMicrosPerMTok int64
	EffectiveFrom           time.Time
}

// CostBasis is the priced cost of one attempt's usage (§5.5 cost block).
type CostBasis struct {
	Currency          string
	AmountMicros      int64
	PriceTableVersion int
}

// Request is the shaped outbound provider request (wire format + endpoint).
// Headers carry everything except authentication: adapters inject the
// provider key at dial time from the vault reader.
type Request struct {
	Method  string
	URL     string
	Headers http.Header
	Body    []byte
	Timeout time.Duration // per-attempt timeout policy (§5.2)
}

// Response is the provider's reply. Body is fully read for non-streaming
// calls (usage parse + passthrough); streaming calls carry the raw body
// stream and the router tees it (no buffering of bodies, §3.4).
type Response struct {
	StatusCode int
	Headers    http.Header
	Body       []byte
	Stream     Stream
}

// Stream is a streaming provider body. Next returns the next SSE data
// payload (the bytes after the "data: " marker, JSON object or the DONE
// sentinel) with its raw event type, or io.EOF at end of stream.
type Stream interface {
	Next() (data []byte, err error)
	Close() error
}

// Adapter is the one Go interface every provider implements (§5.2).
// Implementations are safe for concurrent use.
type Adapter interface {
	Provider() string
	Capabilities() Capabilities

	// Shape builds the outbound request for a neutral request routed to
	// this adapter's candidate (model/region from the routing). Auth is
	// injected at dial time.
	Shape(ctx context.Context, n *NeutralRequest, m ModelRef, stream bool) (*Request, error)

	// ShapePassthrough builds the outbound request for a provider-shaped
	// body arriving on this adapter's passthrough surface (§5.2). The body
	// is forwarded verbatim — no interpretation beyond the endpoint and
	// headers the wire format requires. providerPath is the caller path
	// under /v1/providers/{provider}/ (e.g. "v1/messages").
	ShapePassthrough(ctx context.Context, providerPath string, query string, body []byte, stream bool) (*Request, error)

	// ParsePassthrough parses this adapter's passthrough body into the
	// neutral IR — the translation source when the resolved failover chain
	// crosses wire formats (§5.2). Untranslatable features surface as
	// UntranslatableError (candidate ineligible, recorded) — never a
	// silent field drop.
	ParsePassthrough(body []byte) (*NeutralRequest, error)

	// Dial performs the outbound call with the per-attempt timeout policy.
	// Implementations route through the injected dialer (SSRF-checked and
	// IP-pinned) and inject the provider key into the auth header.
	Dial(ctx context.Context, req *Request, key string) (*Response, error)

	// ParseUsage extracts provider-reported usage from a non-streaming
	// response body; ok is false when the provider reported none (the
	// router then records an estimated fallback per §3.4).
	ParseUsage(body []byte) (Usage, bool)

	// ParseStreamUsage extracts usage from one SSE data payload of a
	// streaming response (final-chunk aware, §5.2). Called per chunk on
	// the tee'd copy; the last reported usage wins.
	ParseStreamUsage(data []byte) (Usage, bool)

	// CostBasis prices usage from a price table (§5.5).
	CostBasis(u Usage, m ModelRef, pt PriceTable) (CostBasis, error)
}

// Errors surfaced by adapters. The router maps them onto failover
// eligibility (§5.2): ErrUnshappable and ErrUntranslatable make a
// candidate ineligible; the rest are per-attempt failures.
var (
	ErrUnshappable    = errors.New("adapter: request cannot be shaped for this provider")
	ErrUntranslatable = errors.New("adapter: request carries features this provider cannot express")
)

// UntranslatableError names the field that made a candidate ineligible —
// recorded on the failover decision, never dropped silently.
type UntranslatableError struct{ Field string }

func (e *UntranslatableError) Error() string {
	return fmt.Sprintf("adapter: %s: %v", e.Field, ErrUntranslatable)
}

func (e *UntranslatableError) Unwrap() error { return ErrUntranslatable }
