package adapter

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fixtures (§8.1: recorded provider responses; no live calls).

const anthropicResponseFixture = `{
  "id": "msg_01XFDUDYJgAACzvnptvVoYEL",
  "type": "message",
  "role": "assistant",
  "model": "claude-sonnet-5-5",
  "content": [{"type": "text", "text": "Hi! My name is Claude."}],
  "stop_reason": "end_turn",
  "usage": {"input_tokens": 100, "output_tokens": 50, "cache_creation_input_tokens": 10, "cache_read_input_tokens": 5}
}`

const openAIResponseFixture = `{
  "id": "chatcmpl-123",
  "object": "chat.completion",
  "model": "gpt-5.2",
  "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hi!"}, "finish_reason": "stop"}],
  "usage": {"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150, "prompt_tokens_details": {"cached_tokens": 20}}
}`

var anthropicStreamFixture = []string{
	`{"type":"message_start","message":{"id":"msg_01","type":"message","role":"assistant","usage":{"input_tokens":100,"output_tokens":1}}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi"}}`,
	`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":50}}`,
	`{"type":"message_stop"}`,
}

var openAIStreamFixture = []string{
	`{"id":"chatcmpl-123","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"role":"assistant"}}]}`,
	`{"id":"chatcmpl-123","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"Hi"}}]}`,
	`{"id":"chatcmpl-123","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150,"prompt_tokens_details":{"cached_tokens":20}}}`,
	`[DONE]`,
}

func neutralForShape() *NeutralRequest {
	temp := 0.7
	return &NeutralRequest{
		Model:  "ignored-per-candidate",
		System: "You are terse.",
		Messages: []Message{
			{Role: RoleUser, Text: "Hello"},
			{Role: RoleAssistant, Text: "Greetings", ToolCalls: []ToolCall{{ID: "call_1", Name: "lookup", Arguments: `{"q":"x"}`}}},
			{Role: RoleTool, Text: "result-data", ToolCallID: "call_1"},
			{Role: RoleUser, Text: "Summarize"},
		},
		Tools:       []Tool{{Name: "lookup", Description: "find things", InputSchema: json.RawMessage(`{"type":"object"}`)}},
		MaxTokens:   512,
		Temperature: &temp,
		Stop:        []string{"STOP"},
	}
}

func TestAnthropicShapeWire(t *testing.T) {
	a := NewAnthropic(AnthropicConfig{})
	req, err := a.Shape(context.Background(), neutralForShape(), ModelRef{Provider: ProviderAnthropic, Model: "claude-sonnet-5-5"}, false)
	if err != nil {
		t.Fatalf("shape: %v", err)
	}
	if req.URL != "https://api.anthropic.com/v1/messages" {
		t.Errorf("url = %q", req.URL)
	}
	var wire anthropicWire
	if err := json.Unmarshal(req.Body, &wire); err != nil {
		t.Fatalf("body: %v", err)
	}
	if wire.Model != "claude-sonnet-5-5" || wire.MaxTokens != 512 || wire.System != "You are terse." {
		t.Errorf("wire header fields wrong: %+v", wire)
	}
	if len(wire.Messages) != 4 {
		t.Fatalf("messages = %d, want 4 (tool results merged per alternation)", len(wire.Messages))
	}
	var blocks []anthropicBlock
	if err := json.Unmarshal(wire.Messages[2].Content, &blocks); err != nil {
		t.Fatalf("tool-result blocks: %v", err)
	}
	if len(blocks) != 1 || blocks[0].Type != "tool_result" || blocks[0].ToolUseID != "call_1" {
		t.Errorf("tool_result block wrong: %+v", blocks)
	}
	if wire.StopSequences == nil || len(wire.StopSequences) != 1 || wire.StopSequences[0] != "STOP" {
		t.Errorf("stop_sequences wrong: %v", wire.StopSequences)
	}
}

func TestAnthropicParseUsage(t *testing.T) {
	a := NewAnthropic(AnthropicConfig{})
	u, ok := a.ParseUsage([]byte(anthropicResponseFixture))
	if !ok {
		t.Fatal("usage not parsed")
	}
	if u.TokensIn != 100 || u.TokensOut != 50 || u.CacheReadTokens != 5 || u.CacheWriteTokens != 10 {
		t.Errorf("usage wrong: %+v", u)
	}
	if u.ProviderRequestID != "msg_01XFDUDYJgAACzvnptvVoYEL" || u.Source != UsageProviderReported {
		t.Errorf("attribution wrong: %+v", u)
	}
	if _, ok := a.ParseUsage([]byte(`{"error":{"type":"overloaded_error"}}`)); ok {
		t.Error("error body parsed as usage")
	}
}

func TestAnthropicParseStreamUsage(t *testing.T) {
	a := NewAnthropic(AnthropicConfig{})
	var merged Usage
	for _, line := range anthropicStreamFixture {
		if u, ok := a.ParseStreamUsage([]byte(line)); ok {
			MergeStreamUsage(&merged, u)
		}
	}
	if merged.TokensIn != 100 || merged.TokensOut != 50 || merged.ProviderRequestID != "msg_01" {
		t.Errorf("merged stream usage wrong: %+v", merged)
	}
}

func TestAnthropicParsePassthrough(t *testing.T) {
	a := NewAnthropic(AnthropicConfig{})
	body := `{"model":"claude-sonnet-5-5","max_tokens":256,"system":"s","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]},{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"f","input":{"x":1}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"done"}]}],"stream":true}`
	n, err := a.ParsePassthrough([]byte(body))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if n.MaxTokens != 256 || n.System != "s" || !n.Stream {
		t.Errorf("scalars wrong: %+v", n)
	}
	if len(n.Messages) != 3 || n.Messages[1].ToolCalls[0].ID != "t1" || n.Messages[2].Role != RoleTool || n.Messages[2].ToolCallID != "t1" {
		t.Errorf("messages wrong: %+v", n.Messages)
	}
	// An untranslatable field makes the candidate ineligible, never dropped.
	if _, err := a.ParsePassthrough([]byte(`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"metadata":{"user_id":"u"}}`)); err == nil || !strings.Contains(err.Error(), "metadata") {
		t.Errorf("want untranslatable metadata, got %v", err)
	}
	// Images cannot cross shapes.
	if _, err := a.ParsePassthrough([]byte(`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":[{"type":"image","source":{}}]}]}`)); err == nil {
		t.Error("want untranslatable image")
	}
}

func TestAnthropicDialInjectsKeyAtDialTime(t *testing.T) {
	var gotKey, gotVersion string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("x-api-key")
		gotVersion = r.Header.Get("anthropic-version")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(anthropicResponseFixture))
	}))
	defer srv.Close()
	a := NewAnthropic(AnthropicConfig{BaseURL: srv.URL})
	req, err := a.Shape(context.Background(), neutralForShape(), ModelRef{Model: "claude-sonnet-5-5"}, false)
	if err != nil {
		t.Fatalf("shape: %v", err)
	}
	resp, err := a.Dial(context.Background(), req, "sk-anthropic-test")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if gotKey != "sk-anthropic-test" {
		t.Errorf("key not injected at dial time: %q", gotKey)
	}
	if gotVersion != anthropicDefaultVersion {
		t.Errorf("version pin wrong: %q", gotVersion)
	}
	if resp.StatusCode != 200 || !strings.Contains(string(resp.Body), "Claude") {
		t.Errorf("response wrong: %d %s", resp.StatusCode, resp.Body)
	}
}

func TestOpenAIShapeWire(t *testing.T) {
	a := NewOpenAI(OpenAIConfig{})
	req, err := a.Shape(context.Background(), neutralForShape(), ModelRef{Model: "gpt-5.2"}, true)
	if err != nil {
		t.Fatalf("shape: %v", err)
	}
	if req.URL != "https://api.openai.com/v1/chat/completions" {
		t.Errorf("url = %q", req.URL)
	}
	var wire openaiRequest
	if err := json.Unmarshal(req.Body, &wire); err != nil {
		t.Fatalf("body: %v", err)
	}
	if wire.Model != "gpt-5.2" || !wire.Stream || wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
		t.Errorf("streaming usage injection wrong: %+v", wire)
	}
	roles := map[string]int{}
	for _, m := range wire.Messages {
		roles[m.Role]++
	}
	if roles["system"] != 1 || roles["user"] != 2 || roles["assistant"] != 1 || roles["tool"] != 1 {
		t.Errorf("role mapping wrong: %v", roles)
	}
}

func TestOpenAIParseUsage(t *testing.T) {
	a := NewOpenAI(OpenAIConfig{})
	u, ok := a.ParseUsage([]byte(openAIResponseFixture))
	if !ok {
		t.Fatal("usage not parsed")
	}
	if u.TokensIn != 100 || u.TokensOut != 50 || u.CacheReadTokens != 20 || u.ProviderRequestID != "chatcmpl-123" {
		t.Errorf("usage wrong: %+v", u)
	}
}

func TestOpenAIParseStreamUsage(t *testing.T) {
	a := NewOpenAI(OpenAIConfig{})
	var merged Usage
	sawDone := false
	for _, line := range openAIStreamFixture {
		if strings.TrimSpace(line) == "[DONE]" {
			sawDone = true
			continue
		}
		if u, ok := a.ParseStreamUsage([]byte(line)); ok {
			MergeStreamUsage(&merged, u)
		}
	}
	if !sawDone {
		t.Fatal("DONE sentinel not recognized")
	}
	if merged.TokensIn != 100 || merged.TokensOut != 50 || merged.CacheReadTokens != 20 {
		t.Errorf("merged stream usage wrong: %+v", merged)
	}
}

func TestOpenAIParsePassthroughStrictWhitelist(t *testing.T) {
	a := NewOpenAI(OpenAIConfig{})
	n, err := a.ParsePassthrough([]byte(`{"model":"gpt-5.2","max_tokens":64,"messages":[{"role":"user","content":"hi"}],"temperature":0.5}`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if n.MaxTokens != 64 || n.Temperature == nil || *n.Temperature != 0.5 {
		t.Errorf("scalars wrong: %+v", n)
	}
	if _, err := a.ParsePassthrough([]byte(`{"model":"m","max_tokens":1,"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_object"}}`)); err == nil || !strings.Contains(err.Error(), "response_format") {
		t.Errorf("want untranslatable response_format, got %v", err)
	}
}

func TestOpenAIDialBearer(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(openAIResponseFixture))
	}))
	defer srv.Close()
	a := NewOpenAI(OpenAIConfig{BaseURL: srv.URL})
	req, _ := a.Shape(context.Background(), neutralForShape(), ModelRef{Model: "gpt-5.2"}, false)
	if _, err := a.Dial(context.Background(), req, "sk-openai-test"); err != nil {
		t.Fatalf("dial: %v", err)
	}
	if gotAuth != "Bearer sk-openai-test" {
		t.Errorf("auth wrong: %q", gotAuth)
	}
}

func TestAzureShapeDeploymentURL(t *testing.T) {
	a := NewAzureOpenAI(AzureConfig{BaseURL: "https://res.example.openai.azure.com", APIVersion: "2024-10-01-preview"})
	req, err := a.Shape(context.Background(), neutralForShape(), ModelRef{Model: "gpt-5-2-deploy"}, false)
	if err != nil {
		t.Fatalf("shape: %v", err)
	}
	want := "https://res.example.openai.azure.com/openai/deployments/gpt-5-2-deploy/chat/completions?api-version=2024-10-01-preview"
	if req.URL != want {
		t.Errorf("url = %q, want %q", req.URL, want)
	}
}

func TestAzurePassthroughDeploymentFromPath(t *testing.T) {
	a := NewAzureOpenAI(AzureConfig{BaseURL: "https://res.example.openai.azure.com"})
	req, err := a.ShapePassthrough(context.Background(), "openai/deployments/dep-1/chat/completions", "", []byte(`{"messages":[{"role":"user","content":"hi"}],"max_tokens":8}`), false)
	if err != nil {
		t.Fatalf("passthrough: %v", err)
	}
	if !strings.Contains(req.URL, "/openai/deployments/dep-1/chat/completions") || !strings.Contains(req.URL, "api-version=") {
		t.Errorf("url wrong: %q", req.URL)
	}
	if _, err := a.ShapePassthrough(context.Background(), "v1/chat/completions", "", nil, false); err == nil {
		t.Error("non-deployment path accepted")
	}
}

func TestAzureDialAPIKeyHeader(t *testing.T) {
	var gotKey string
	var gotURL string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey = r.Header.Get("api-key")
		gotURL = r.URL.String()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(openAIResponseFixture))
	}))
	defer srv.Close()
	a := NewAzureOpenAI(AzureConfig{BaseURL: srv.URL})
	req, _ := a.Shape(context.Background(), neutralForShape(), ModelRef{Model: "dep-1"}, false)
	if _, err := a.Dial(context.Background(), req, "azure-key-1"); err != nil {
		t.Fatalf("dial: %v", err)
	}
	if gotKey != "azure-key-1" {
		t.Errorf("api-key wrong: %q", gotKey)
	}
	if !strings.Contains(gotURL, "api-version=") {
		t.Errorf("api-version missing: %q", gotURL)
	}
}

func TestCostBasisPinnedMath(t *testing.T) {
	// Anthropic: input 3000 micros/MTok, output 15000, cache read 300, cache write 3750.
	an := NewAnthropic(AnthropicConfig{})
	cb, err := an.CostBasis(
		Usage{TokensIn: 1_000_000, TokensOut: 1_000_000, CacheReadTokens: 1_000_000, CacheWriteTokens: 1_000_000},
		ModelRef{Model: "claude-sonnet-5-5"},
		PriceTable{Version: 7, InputMicrosPerMTok: 3000, OutputMicrosPerMTok: 15000, CacheReadMicrosPerMTok: 300, CacheWriteMicrosPerMTok: 3750},
	)
	if err != nil {
		t.Fatalf("anthropic cost: %v", err)
	}
	if want := int64(3000 + 15000 + 300 + 3750); cb.AmountMicros != want {
		t.Errorf("anthropic cost = %d, want %d", cb.AmountMicros, want)
	}
	if cb.PriceTableVersion != 7 || cb.Currency != "USD" {
		t.Errorf("cost attribution wrong: %+v", cb)
	}
	// OpenAI: cached share re-priced; prompt_tokens includes cached.
	oa := NewOpenAI(OpenAIConfig{})
	cb, err = oa.CostBasis(
		Usage{TokensIn: 1_000_000, CacheReadTokens: 400_000, TokensOut: 1_000_000},
		ModelRef{Model: "gpt-5.2"},
		PriceTable{Version: 3, InputMicrosPerMTok: 1250, OutputMicrosPerMTok: 10000, CacheReadMicrosPerMTok: 125},
	)
	if err != nil {
		t.Fatalf("openai cost: %v", err)
	}
	// (1_000_000-400_000)*1250 + 400_000*125 + 1_000_000*10000, per MTok
	if want := int64(600_000*1250/1_000_000 + 400_000*125/1_000_000 + 1_000_000*10000/1_000_000); cb.AmountMicros != want {
		t.Errorf("openai cost = %d, want %d", cb.AmountMicros, want)
	}
	// Zero-version table refuses (cost basis integrity, §5.5).
	if _, err := an.CostBasis(Usage{}, ModelRef{}, PriceTable{}); err == nil {
		t.Error("empty price table accepted")
	}
}

func TestSSERespNext(t *testing.T) {
	body := "event: message_start\ndata: {\"a\":1}\n\ndata: {\"b\":2}\n\ndata: [DONE]\n\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	defer resp.Body.Close() //nolint:errcheck
	s := newSSEResp(resp)
	want := []string{`{"a":1}`, `{"b":2}`, `[DONE]`}
	for i, w := range want {
		got, err := s.Next()
		if err != nil {
			t.Fatalf("next %d: %v", i, err)
		}
		if string(got) != w {
			t.Errorf("next %d = %q, want %q", i, got, w)
		}
	}
	if _, err := s.Next(); err != io.EOF {
		t.Errorf("final next = %v, want io.EOF", err)
	}
	if err := s.Close(); err != nil {
		t.Errorf("close: %v", err)
	}
}

func TestSSERespNonSSETolerance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":"nope"}`))
	}))
	defer srv.Close()
	resp, err := http.Get(srv.URL) //nolint:bodyclose,noctx // test server
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close() //nolint:errcheck
	s := newSSEResp(resp)
	got, err := s.Next()
	if err != nil || string(got) != `{"error":"nope"}` {
		t.Errorf("non-SSE tolerance broken: %q %v", got, err)
	}
}

func TestRegistryProviders(t *testing.T) {
	r := NewRegistry(RegistryConfig{})
	if got := r.Providers(); len(got) != 3 {
		t.Errorf("providers = %v, want 3 compiled-in", got)
	}
	for _, p := range []string{ProviderAnthropic, ProviderOpenAI, ProviderAzureOpenAI} {
		if _, ok := r.Get(p); !ok {
			t.Errorf("provider %q missing", p)
		}
	}
	if _, ok := r.Get("unknown"); ok {
		t.Error("unknown provider resolved")
	}
}

func TestNeutralEstimateTokensMargin(t *testing.T) {
	n := &NeutralRequest{Model: "m", MaxTokens: 10, Messages: []Message{{Role: RoleUser, Text: strings.Repeat("x", 400)}}}
	// 400 chars → ~100 tokens base; margin compounds on top.
	est := n.EstimateTokens()
	if est < 100 {
		t.Errorf("estimate too low: %d", est)
	}
	if est > 140 {
		t.Errorf("estimate implausible: %d", est)
	}
}

// passthrough stream-usage injection (meter==bill on streams).

func TestShapePassthroughInjectsStreamUsage(t *testing.T) {
	a := NewOpenAI(OpenAIConfig{})

	req, err := a.ShapePassthrough(context.Background(), "v1/chat/completions", "", []byte(`{"model":"m","stream":true}`), true)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		StreamOptions *struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal(req.Body, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
		t.Errorf("include_usage not injected: %s", req.Body)
	}

	// An explicit include_usage=true rides through byte-for-byte — no
	// rewrite of a body that already asked for usage.
	in := []byte(`{"model":"m","stream":true,"stream_options":{"include_usage":true}}`)
	req, err = a.ShapePassthrough(context.Background(), "v1/chat/completions", "", in, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req.Body, in) {
		t.Errorf("explicit include_usage body rewritten: %s", req.Body)
	}

	// An explicit false is overridden: honoring it would re-open the
	// uncharged-stream bypass with a one-byte client change.
	in = []byte(`{"model":"m","stream":true,"stream_options":{"include_usage":false}}`)
	req, err = a.ShapePassthrough(context.Background(), "v1/chat/completions", "", in, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(req.Body, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
		t.Errorf("explicit include_usage=false not overridden: %s", req.Body)
	}

	// Non-streaming bodies pass through untouched.
	in = []byte(`{"model":"m","stream":false}`)
	req, err = a.ShapePassthrough(context.Background(), "v1/chat/completions", "", in, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(req.Body, in) {
		t.Errorf("non-stream body rewritten: %s", req.Body)
	}
}

func TestAzureShapePassthroughInjectsStreamUsage(t *testing.T) {
	a := NewAzureOpenAI(AzureConfig{BaseURL: "https://res.example.openai.azure.com"})
	req, err := a.ShapePassthrough(context.Background(), "openai/deployments/dep-1/chat/completions", "", []byte(`{"model":"m","stream":true}`), true)
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		StreamOptions *struct {
			IncludeUsage bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal(req.Body, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.StreamOptions == nil || !wire.StreamOptions.IncludeUsage {
		t.Errorf("azure include_usage not injected: %s", req.Body)
	}
}
