package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// OpenAIConfig pins the compiled-in endpoint for the OpenAI adapter.
// Custom base URLs are admin-gated via chart values (§7.8) and every dial
// still passes the SSRF-checked dialer.
type OpenAIConfig struct {
	BaseURL    string
	HTTPClient *http.Client
}

const (
	openaiDefaultBase    = "https://api.openai.com"
	openaiCompletionsPth = "/v1/chat/completions"
	openaiAPIVersionPin  = "2023-06-01" // unused on OpenAI proper; kept for config-shape parity
)

// OpenAIAdapter speaks the OpenAI chat-completions wire format
// (version-pinned per release, umbrella R6).
type OpenAIAdapter struct {
	base   string
	client *http.Client
}

// NewOpenAI builds the adapter; empty config fields take compiled defaults.
func NewOpenAI(cfg OpenAIConfig) *OpenAIAdapter {
	base := cfg.BaseURL
	if base == "" {
		base = openaiDefaultBase
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	return &OpenAIAdapter{base: strings.TrimRight(base, "/"), client: client}
}

// Provider implements Adapter.
func (a *OpenAIAdapter) Provider() string { return ProviderOpenAI }

// Capabilities implements Adapter.
func (a *OpenAIAdapter) Capabilities() Capabilities {
	return Capabilities{Streaming: true, ToolUse: true, Vision: false, CountTokens: false, UsageInStream: true}
}

// openaiRequest is the pinned chat-completions request shape. Field names
// are the wire contract; extra keys never sent.
type openaiRequest struct {
	Model         string          `json:"model"`
	Messages      []openaiMessage `json:"messages"`
	MaxTokens     int             `json:"max_tokens,omitempty"`
	Temperature   *float64        `json:"temperature,omitempty"`
	TopP          *float64        `json:"top_p,omitempty"`
	Stop          []string        `json:"stop,omitempty"`
	Stream        bool            `json:"stream,omitempty"`
	StreamOptions *openaiStreamOp `json:"stream_options,omitempty"`
	Tools         []openaiTool    `json:"tools,omitempty"`
}

type openaiStreamOp struct {
	IncludeUsage bool `json:"include_usage"`
}

type openaiMessage struct {
	Role       string           `json:"role"`
	Content    *string          `json:"content,omitempty"`
	ToolCalls  []openaiToolCall `json:"tool_calls,omitempty"`
	ToolCallID string           `json:"tool_call_id,omitempty"`
}

type openaiToolCall struct {
	ID       string         `json:"id"`
	Type     string         `json:"type"`
	Function openaiToolFunc `json:"function"`
}

type openaiToolFunc struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

type openaiTool struct {
	Type     string         `json:"type"`
	Function openaiToolSpec `json:"function"`
}

type openaiToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// Shape implements Adapter.
func (a *OpenAIAdapter) Shape(_ context.Context, n *NeutralRequest, m ModelRef, stream bool) (*Request, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(a.neutralToWire(n, m, stream))
	if err != nil {
		return nil, fmt.Errorf("openai: shape: %w", err)
	}
	req := &Request{
		Method: http.MethodPost,
		URL:    a.base + openaiCompletionsPth,
		Body:   body,
	}
	req.Headers = http.Header{}
	req.Headers.Set("Content-Type", "application/json")
	return req, nil
}

func (a *OpenAIAdapter) neutralToWire(n *NeutralRequest, m ModelRef, stream bool) *openaiRequest {
	out := &openaiRequest{Model: m.Model, MaxTokens: n.MaxTokens, Stream: stream}
	if stream {
		// §5.2: streaming always requests provider usage in the final chunk.
		out.StreamOptions = &openaiStreamOp{IncludeUsage: true}
	}
	if n.System != "" {
		sys := n.System
		out.Messages = append(out.Messages, openaiMessage{Role: "system", Content: &sys})
	}
	for _, msg := range n.Messages {
		switch msg.Role {
		case RoleTool:
			c := msg.Text
			out.Messages = append(out.Messages, openaiMessage{Role: "tool", Content: &c, ToolCallID: msg.ToolCallID})
		case RoleAssistant:
			om := openaiMessage{Role: "assistant"}
			if msg.Text != "" {
				c := msg.Text
				om.Content = &c
			}
			for _, tc := range msg.ToolCalls {
				om.ToolCalls = append(om.ToolCalls, openaiToolCall{ID: tc.ID, Type: "function", Function: openaiToolFunc{Name: tc.Name, Arguments: tc.Arguments}})
			}
			out.Messages = append(out.Messages, om)
		default:
			c := msg.Text
			out.Messages = append(out.Messages, openaiMessage{Role: string(msg.Role), Content: &c})
		}
	}
	out.Temperature = n.Temperature
	out.TopP = n.TopP
	out.Stop = n.Stop
	for _, t := range n.Tools {
		out.Tools = append(out.Tools, openaiTool{Type: "function", Function: openaiToolSpec{Name: t.Name, Description: t.Description, Parameters: t.InputSchema}})
	}
	return out
}

// openaiKnownKeys is the passthrough-field whitelist (§5.2): anything else
// in a passthrough body makes a cross-shape failover candidate ineligible
// rather than being dropped silently.
var openaiKnownKeys = map[string]bool{
	"model": true, "messages": true, "max_tokens": true, "max_completion_tokens": true,
	"temperature": true, "top_p": true, "stop": true, "stream": true,
	"stream_options": true, "tools": true, "n": true, "user": true,
}

// ShapePassthrough implements Adapter.
func (a *OpenAIAdapter) ShapePassthrough(_ context.Context, providerPath, query string, body []byte, stream bool) (*Request, error) {
	if providerPath != "v1/chat/completions" {
		return nil, fmt.Errorf("openai: passthrough path %q: %w", providerPath, ErrUnshappable)
	}
	if stream {
		body = injectStreamUsage(body)
	}
	req := &Request{
		Method: http.MethodPost,
		URL:    a.base + openaiCompletionsPth + querySuffix(query),
		Body:   body,
	}
	req.Headers = http.Header{}
	req.Headers.Set("Content-Type", "application/json")
	return req, nil
}

// injectStreamUsage forces stream_options.include_usage=true onto a
// streaming body so usage is always reported (meter==bill): a
// passthrough without it never gets a usage chunk, and settle would
// release an unbilled stream. An explicit client include_usage=true is
// honored byte-for-byte (no rewrite); an explicit FALSE is overridden —
// honoring it would hand any lease-holder the bypass with a one-byte
// change, and the only client-visible delta is the extra final usage
// chunk the provider emits. Unparsable bodies pass through untouched
// (the provider rejects them).
func injectStreamUsage(body []byte) []byte {
	var wire map[string]json.RawMessage
	if json.Unmarshal(body, &wire) != nil {
		return body
	}
	if so, ok := wire["stream_options"]; ok {
		var opts struct {
			IncludeUsage bool `json:"include_usage"`
		}
		if json.Unmarshal(so, &opts) == nil && opts.IncludeUsage {
			return body
		}
	}
	wire["stream_options"] = json.RawMessage(`{"include_usage":true}`)
	out, err := json.Marshal(wire)
	if err != nil {
		return body
	}
	return out
}

func querySuffix(q string) string {
	if q == "" {
		return ""
	}
	if !strings.HasPrefix(q, "?") {
		q = "?" + q
	}
	return q
}

// ParsePassthrough implements Adapter.
func (a *OpenAIAdapter) ParsePassthrough(body []byte) (*NeutralRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("openai: passthrough body: %w", err)
	}
	for k := range raw {
		if !openaiKnownKeys[k] {
			return nil, &UntranslatableError{Field: k}
		}
	}
	n := &NeutralRequest{}
	if v, ok := raw["model"]; ok {
		_ = json.Unmarshal(v, &n.Model) // router overrides per candidate; kept for the record
	}
	if v, ok := raw["max_tokens"]; ok {
		if err := json.Unmarshal(v, &n.MaxTokens); err != nil {
			return nil, fmt.Errorf("openai: max_tokens: %w", err)
		}
	} else if v, ok := raw["max_completion_tokens"]; ok {
		if err := json.Unmarshal(v, &n.MaxTokens); err != nil {
			return nil, fmt.Errorf("openai: max_completion_tokens: %w", err)
		}
	}
	msgsRaw, _ := raw["messages"]
	if len(msgsRaw) == 0 {
		return nil, fmt.Errorf("openai: passthrough: %w", ErrUnshappable)
	}
	var wire []openaiMessage
	if err := json.Unmarshal(msgsRaw, &wire); err != nil {
		return nil, fmt.Errorf("openai: messages: %w", err)
	}
	for _, m := range wire {
		switch m.Role {
		case "system":
			if n.System == "" {
				n.System = deref(m.Content)
			}
		case "tool":
			n.Messages = append(n.Messages, Message{Role: RoleTool, Text: deref(m.Content), ToolCallID: m.ToolCallID})
		case "assistant":
			am := Message{Role: RoleAssistant, Text: deref(m.Content)}
			for _, tc := range m.ToolCalls {
				am.ToolCalls = append(am.ToolCalls, ToolCall{ID: tc.ID, Name: tc.Function.Name, Arguments: tc.Function.Arguments})
			}
			n.Messages = append(n.Messages, am)
		default:
			n.Messages = append(n.Messages, Message{Role: Role(m.Role), Text: deref(m.Content)})
		}
	}
	if v, ok := raw["temperature"]; ok {
		_ = json.Unmarshal(v, &n.Temperature)
	}
	if v, ok := raw["top_p"]; ok {
		_ = json.Unmarshal(v, &n.TopP)
	}
	if v, ok := raw["stop"]; ok {
		_ = json.Unmarshal(v, &n.Stop)
	}
	if v, ok := raw["stream"]; ok {
		_ = json.Unmarshal(v, &n.Stream)
	}
	if v, ok := raw["tools"]; ok {
		var wt []openaiTool
		if err := json.Unmarshal(v, &wt); err != nil {
			return nil, &UntranslatableError{Field: "tools"}
		}
		for _, t := range wt {
			if t.Type != "function" {
				return nil, &UntranslatableError{Field: "tools.type"}
			}
			n.Tools = append(n.Tools, Tool{Name: t.Function.Name, Description: t.Function.Description, InputSchema: t.Function.Parameters})
		}
	}
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return n, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// Dial implements Adapter: injects the vault-resolved key at dial time
// (§7.2) and never logs or emits it.
func (a *OpenAIAdapter) Dial(ctx context.Context, req *Request, key string) (*Response, error) {
	return dialJSON(ctx, a.client, req, func(h http.Header) { h.Set("Authorization", "Bearer "+key) })
}

// openaiUsage is the pinned usage block.
type openaiUsage struct {
	PromptTokens       int64 `json:"prompt_tokens"`
	CompletionTokens   int64 `json:"completion_tokens"`
	PromptTokensDetail *struct {
		CachedTokens int64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
}

// ParseUsage implements Adapter.
func (a *OpenAIAdapter) ParseUsage(body []byte) (Usage, bool) {
	var wire struct {
		ID    string       `json:"id"`
		Usage *openaiUsage `json:"usage"`
	}
	if err := json.Unmarshal(body, &wire); err != nil || wire.Usage == nil {
		return Usage{}, false
	}
	u := Usage{
		TokensIn:          wire.Usage.PromptTokens,
		TokensOut:         wire.Usage.CompletionTokens,
		ProviderRequestID: wire.ID,
		Source:            UsageProviderReported,
	}
	if wire.Usage.PromptTokensDetail != nil {
		u.CacheReadTokens = wire.Usage.PromptTokensDetail.CachedTokens
	}
	return u, true
}

// ParseStreamUsage implements Adapter (final-chunk aware: the last chunk
// carrying a non-null usage block wins; merge semantics per §5.2).
func (a *OpenAIAdapter) ParseStreamUsage(data []byte) (Usage, bool) {
	if bytes.Equal(bytes.TrimSpace(data), []byte("[DONE]")) {
		return Usage{}, false
	}
	var wire struct {
		ID    string       `json:"id"`
		Usage *openaiUsage `json:"usage"`
	}
	if err := json.Unmarshal(data, &wire); err != nil || wire.Usage == nil {
		return Usage{}, false
	}
	u := Usage{ProviderRequestID: wire.ID, Source: UsageProviderReported}
	if wire.Usage.PromptTokens > 0 {
		u.TokensIn = wire.Usage.PromptTokens
	}
	if wire.Usage.CompletionTokens > 0 {
		u.TokensOut = wire.Usage.CompletionTokens
	}
	if wire.Usage.PromptTokensDetail != nil {
		u.CacheReadTokens = wire.Usage.PromptTokensDetail.CachedTokens
	}
	return u, u.TokensIn > 0 || u.TokensOut > 0
}

// CostBasis implements Adapter. OpenAI bills cached prompt tokens at the
// cache rate (prompt_tokens includes the cached portion), so the cached
// share is re-priced against the input rate.
func (a *OpenAIAdapter) CostBasis(u Usage, m ModelRef, pt PriceTable) (CostBasis, error) {
	if pt.Version == 0 {
		return CostBasis{}, fmt.Errorf("openai: no price table for %s/%s", m.Provider, m.Model)
	}
	inRate := pt.InputMicrosPerMTok
	cached := u.CacheReadTokens
	readRate := pt.CacheReadMicrosPerMTok
	if readRate == 0 {
		readRate = inRate
	}
	amount := micros(u.TokensIn-cached, inRate) +
		micros(cached, readRate) +
		micros(u.TokensOut, pt.OutputMicrosPerMTok)
	currency := pt.Currency
	if currency == "" {
		currency = "USD"
	}
	return CostBasis{Currency: currency, AmountMicros: amount, PriceTableVersion: pt.Version}, nil
}

// micros prices token counts: tokens × micros-per-MTok ÷ 1M, floored.
func micros(tokens, microsPerMTok int64) int64 {
	if tokens <= 0 || microsPerMTok <= 0 {
		return 0
	}
	return tokens * microsPerMTok / 1_000_000
}

// dialJSON is the shared outbound call: applies the per-attempt timeout,
// injects auth at dial time, and reads non-streaming bodies fully
// (streaming bodies wrap in the SSE reader — no buffering, §3.4).
//
// The attempt context is bound to the response's lifetime, not the
// function's: a stream's body is tied to the request context, so the
// deadline must stay armed until the stream is closed (cancelOnClose).
// The router only sets Timeout for non-streaming attempts; the header
// phase of a stream is bounded by the transport's ResponseHeaderTimeout.
func dialJSON(ctx context.Context, client *http.Client, req *Request, auth func(http.Header)) (*Response, error) {
	dctx := ctx
	var cancel context.CancelFunc
	if req.Timeout > 0 {
		dctx, cancel = context.WithTimeout(ctx, req.Timeout)
	}
	stop := func() {
		if cancel != nil {
			cancel()
		}
	}
	hr, err := http.NewRequestWithContext(dctx, req.Method, req.URL, bytes.NewReader(req.Body))
	if err != nil {
		stop()
		return nil, err
	}
	for k, vs := range req.Headers {
		for _, v := range vs {
			hr.Header.Set(k, v)
		}
	}
	auth(hr.Header)
	resp, err := client.Do(hr)
	if err != nil {
		stop()
		return nil, err
	}
	isSSE := strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream")
	out := &Response{StatusCode: resp.StatusCode, Headers: resp.Header}
	if isSSE {
		out.Stream = &cancelOnClose{Stream: newSSEResp(resp), cancel: cancel}
		return out, nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	stop()
	if err != nil {
		return nil, err
	}
	out.Body = body
	return out, nil
}

// cancelOnClose releases the attempt context when the stream closes —
// the deadline cannot outlive the body it governs.
type cancelOnClose struct {
	Stream
	cancel context.CancelFunc
}

func (s *cancelOnClose) Close() error {
	err := s.Stream.Close()
	if s.cancel != nil {
		s.cancel()
	}
	return err
}
