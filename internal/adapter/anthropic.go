package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// AnthropicConfig pins the compiled-in endpoint for the Anthropic adapter.
// Custom base URLs are admin-gated (§7.8); dials pass the SSRF-checked
// dialer.
type AnthropicConfig struct {
	BaseURL    string
	HTTPClient *http.Client
	// APIVersion pins the wire version per release (umbrella R6). Empty =
	// the compiled default.
	APIVersion string
}

const (
	anthropicDefaultBase    = "https://api.anthropic.com"
	anthropicMessagesPath   = "/v1/messages"
	anthropicDefaultVersion = "2023-06-01"
)

// AnthropicAdapter speaks the Anthropic messages wire format.
type AnthropicAdapter struct {
	base       string
	client     *http.Client
	apiVersion string
}

// NewAnthropic builds the adapter; empty config fields take compiled defaults.
func NewAnthropic(cfg AnthropicConfig) *AnthropicAdapter {
	base := cfg.BaseURL
	if base == "" {
		base = anthropicDefaultBase
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	v := cfg.APIVersion
	if v == "" {
		v = anthropicDefaultVersion
	}
	return &AnthropicAdapter{base: strings.TrimRight(base, "/"), client: client, apiVersion: v}
}

// Provider implements Adapter.
func (a *AnthropicAdapter) Provider() string { return ProviderAnthropic }

// Capabilities implements Adapter.
func (a *AnthropicAdapter) Capabilities() Capabilities {
	return Capabilities{Streaming: true, ToolUse: true, Vision: true, CountTokens: false, UsageInStream: true}
}

// anthropicWire is the pinned messages request shape.
type anthropicWire struct {
	Model         string          `json:"model"`
	MaxTokens     int             `json:"max_tokens"`
	System        string          `json:"system,omitempty"`
	Messages      []anthropicMsg  `json:"messages"`
	Tools         []anthropicTool `json:"tools,omitempty"`
	Temperature   *float64        `json:"temperature,omitempty"`
	TopP          *float64        `json:"top_p,omitempty"`
	StopSequences []string        `json:"stop_sequences,omitempty"`
	Stream        bool            `json:"stream,omitempty"`
}

type anthropicMsg struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content"` // string or block array
}

type anthropicBlock struct {
	Type string `json:"type"`
	// text
	Text string `json:"text,omitempty"`
	// tool_use
	ID    string          `json:"id,omitempty"`
	Name  string          `json:"name,omitempty"`
	Input json.RawMessage `json:"input,omitempty"`
	// tool_result
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Content   json.RawMessage `json:"content,omitempty"`
}

type anthropicTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"`
}

// Shape implements Adapter.
func (a *AnthropicAdapter) Shape(_ context.Context, n *NeutralRequest, m ModelRef, stream bool) (*Request, error) {
	if err := n.Validate(); err != nil {
		return nil, err
	}
	wire := anthropicWire{Model: m.Model, MaxTokens: n.MaxTokens, System: n.System, Stream: stream}
	// Anthropic requires strict user/assistant alternation with tool
	// results inside user messages: consecutive IR tool messages merge
	// into one user message of tool_result blocks.
	var pending []anthropicBlock
	flush := func() {
		if len(pending) > 0 {
			b, _ := json.Marshal(pending)
			wire.Messages = append(wire.Messages, anthropicMsg{Role: "user", Content: b})
			pending = nil
		}
	}
	for _, msg := range n.Messages {
		switch msg.Role {
		case RoleTool:
			block := anthropicBlock{Type: "tool_result", ToolUseID: msg.ToolCallID}
			if msg.Text != "" {
				block.Content, _ = json.Marshal(msg.Text)
			}
			pending = append(pending, block)
		case RoleAssistant:
			flush()
			var blocks []anthropicBlock
			if msg.Text != "" {
				blocks = append(blocks, anthropicBlock{Type: "text", Text: msg.Text})
			}
			for _, tc := range msg.ToolCalls {
				var input json.RawMessage = json.RawMessage("{}")
				if tc.Arguments != "" {
					input = json.RawMessage(tc.Arguments)
				}
				blocks = append(blocks, anthropicBlock{Type: "tool_use", ID: tc.ID, Name: tc.Name, Input: input})
			}
			b, _ := json.Marshal(blocks)
			wire.Messages = append(wire.Messages, anthropicMsg{Role: "assistant", Content: b})
		default:
			flush()
			b, _ := json.Marshal([]anthropicBlock{{Type: "text", Text: msg.Text}})
			wire.Messages = append(wire.Messages, anthropicMsg{Role: "user", Content: b})
		}
	}
	flush()
	for _, t := range n.Tools {
		wire.Tools = append(wire.Tools, anthropicTool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
	}
	wire.Temperature = n.Temperature
	wire.TopP = n.TopP
	wire.StopSequences = n.Stop

	body, err := json.Marshal(wire)
	if err != nil {
		return nil, fmt.Errorf("anthropic: shape: %w", err)
	}
	req := &Request{Method: http.MethodPost, URL: a.base + anthropicMessagesPath, Body: body}
	req.Headers = http.Header{}
	req.Headers.Set("Content-Type", "application/json")
	return req, nil
}

// anthropicKnownKeys is the passthrough whitelist (§5.2) — anything else
// makes a cross-shape failover candidate ineligible (recorded, never
// silently dropped).
var anthropicKnownKeys = map[string]bool{
	"model": true, "max_tokens": true, "system": true, "messages": true,
	"tools": true, "temperature": true, "top_p": true, "top_k": true,
	"stop_sequences": true, "stream": true,
}

// ShapePassthrough implements Adapter.
func (a *AnthropicAdapter) ShapePassthrough(_ context.Context, providerPath, query string, body []byte, _ bool) (*Request, error) {
	if providerPath != "v1/messages" {
		return nil, fmt.Errorf("anthropic: passthrough path %q: %w", providerPath, ErrUnshappable)
	}
	req := &Request{Method: http.MethodPost, URL: a.base + anthropicMessagesPath + querySuffix(query), Body: body}
	req.Headers = http.Header{}
	req.Headers.Set("Content-Type", "application/json")
	return req, nil
}

// ParsePassthrough implements Adapter.
func (a *AnthropicAdapter) ParsePassthrough(body []byte) (*NeutralRequest, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("anthropic: passthrough body: %w", err)
	}
	for k := range raw {
		if !anthropicKnownKeys[k] {
			return nil, &UntranslatableError{Field: k}
		}
	}
	n := &NeutralRequest{}
	if v, ok := raw["model"]; ok {
		_ = json.Unmarshal(v, &n.Model)
	}
	if v, ok := raw["max_tokens"]; ok {
		if err := json.Unmarshal(v, &n.MaxTokens); err != nil {
			return nil, fmt.Errorf("anthropic: max_tokens: %w", err)
		}
	}
	if v, ok := raw["system"]; ok {
		var sys string
		if err := json.Unmarshal(v, &sys); err == nil {
			n.System = sys
		} else {
			// Block-array system prompts: carry the text parts, fail on
			// anything else (images are not expressible cross-shape).
			var blocks []anthropicBlock
			if err := json.Unmarshal(v, &blocks); err != nil {
				return nil, &UntranslatableError{Field: "system"}
			}
			var sb strings.Builder
			for _, b := range blocks {
				if b.Type != "text" {
					return nil, &UntranslatableError{Field: "system." + b.Type}
				}
				sb.WriteString(b.Text)
			}
			n.System = sb.String()
		}
	}
	msgsRaw, _ := raw["messages"]
	if len(msgsRaw) == 0 {
		return nil, fmt.Errorf("anthropic: passthrough: %w", ErrUnshappable)
	}
	var wire []anthropicMsg
	if err := json.Unmarshal(msgsRaw, &wire); err != nil {
		return nil, fmt.Errorf("anthropic: messages: %w", err)
	}
	for _, m := range wire {
		var blocks []anthropicBlock
		if err := json.Unmarshal(m.Content, &blocks); err != nil {
			var s string
			if err := json.Unmarshal(m.Content, &s); err != nil {
				return nil, &UntranslatableError{Field: "messages.content"}
			}
			blocks = []anthropicBlock{{Type: "text", Text: s}}
		}
		for _, b := range blocks {
			switch b.Type {
			case "text":
				n.Messages = append(n.Messages, Message{Role: Role(m.Role), Text: b.Text})
			case "tool_use":
				if m.Role != "assistant" {
					return nil, &UntranslatableError{Field: "messages.tool_use"}
				}
				found := false
				for i := len(n.Messages) - 1; i >= 0 && !found; i-- {
					if n.Messages[i].Role == RoleAssistant {
						n.Messages[i].ToolCalls = append(n.Messages[i].ToolCalls, ToolCall{ID: b.ID, Name: b.Name, Arguments: string(b.Input)})
						found = true
					}
				}
				if !found {
					n.Messages = append(n.Messages, Message{Role: RoleAssistant, ToolCalls: []ToolCall{{ID: b.ID, Name: b.Name, Arguments: string(b.Input)}}})
				}
			case "tool_result":
				text := ""
				if len(b.Content) > 0 {
					var s string
					if err := json.Unmarshal(b.Content, &s); err == nil {
						text = s
					} else {
						return nil, &UntranslatableError{Field: "messages.tool_result.content"}
					}
				}
				n.Messages = append(n.Messages, Message{Role: RoleTool, Text: text, ToolCallID: b.ToolUseID})
			default:
				return nil, &UntranslatableError{Field: "messages." + b.Type}
			}
		}
	}
	if v, ok := raw["temperature"]; ok {
		_ = json.Unmarshal(v, &n.Temperature)
	}
	if v, ok := raw["top_p"]; ok {
		_ = json.Unmarshal(v, &n.TopP)
	}
	if v, ok := raw["stop_sequences"]; ok {
		_ = json.Unmarshal(v, &n.Stop)
	}
	if v, ok := raw["stream"]; ok {
		_ = json.Unmarshal(v, &n.Stream)
	}
	if v, ok := raw["tools"]; ok {
		var wt []anthropicTool
		if err := json.Unmarshal(v, &wt); err != nil {
			return nil, &UntranslatableError{Field: "tools"}
		}
		for _, t := range wt {
			n.Tools = append(n.Tools, Tool{Name: t.Name, Description: t.Description, InputSchema: t.InputSchema})
		}
	}
	if err := n.Validate(); err != nil {
		return nil, err
	}
	return n, nil
}

// Dial implements Adapter: injects the vault-resolved key at dial time (§7.2).
func (a *AnthropicAdapter) Dial(ctx context.Context, req *Request, key string) (*Response, error) {
	return dialJSON(ctx, a.client, req, func(h http.Header) {
		h.Set("x-api-key", key)
		h.Set("anthropic-version", a.apiVersion)
	})
}

// anthropicUsage is the pinned usage block (input excludes cache classes,
// which bill separately).
type anthropicUsage struct {
	InputTokens              int64 `json:"input_tokens"`
	OutputTokens             int64 `json:"output_tokens"`
	CacheCreationInputTokens int64 `json:"cache_creation_input_tokens"`
	CacheReadInputTokens     int64 `json:"cache_read_input_tokens"`
}

// ParseUsage implements Adapter.
func (a *AnthropicAdapter) ParseUsage(body []byte) (Usage, bool) {
	var wire struct {
		ID    string          `json:"id"`
		Usage *anthropicUsage `json:"usage"`
	}
	if err := json.Unmarshal(body, &wire); err != nil || wire.Usage == nil {
		return Usage{}, false
	}
	return Usage{
		TokensIn:          wire.Usage.InputTokens,
		TokensOut:         wire.Usage.OutputTokens,
		CacheReadTokens:   wire.Usage.CacheReadInputTokens,
		CacheWriteTokens:  wire.Usage.CacheCreationInputTokens,
		ProviderRequestID: wire.ID,
		Source:            UsageProviderReported,
	}, true
}

// ParseStreamUsage implements Adapter: message_start carries input usage,
// message_delta carries cumulative output (§5.2 final-chunk aware; merge
// per MergeStreamUsage).
func (a *AnthropicAdapter) ParseStreamUsage(data []byte) (Usage, bool) {
	var wire struct {
		Type    string `json:"type"`
		Message struct {
			ID    string          `json:"id"`
			Usage *anthropicUsage `json:"usage"`
		} `json:"message"`
		Usage *anthropicUsage `json:"usage"`
	}
	if err := json.Unmarshal(data, &wire); err != nil {
		return Usage{}, false
	}
	u := Usage{Source: UsageProviderReported}
	switch wire.Type {
	case "message_start":
		if wire.Message.Usage != nil {
			u.TokensIn = wire.Message.Usage.InputTokens
			u.CacheReadTokens = wire.Message.Usage.CacheReadInputTokens
			u.CacheWriteTokens = wire.Message.Usage.CacheCreationInputTokens
			u.ProviderRequestID = wire.Message.ID
		}
	case "message_delta":
		if wire.Usage != nil {
			u.TokensOut = wire.Usage.OutputTokens
			if wire.Usage.InputTokens > 0 {
				u.TokensIn = wire.Usage.InputTokens
			}
			if wire.Usage.CacheReadInputTokens > 0 {
				u.CacheReadTokens = wire.Usage.CacheReadInputTokens
			}
			if wire.Usage.CacheCreationInputTokens > 0 {
				u.CacheWriteTokens = wire.Usage.CacheCreationInputTokens
			}
		}
	default:
		return Usage{}, false
	}
	return u, u.TokensIn > 0 || u.TokensOut > 0 || u.CacheReadTokens > 0 || u.CacheWriteTokens > 0
}

// CostBasis implements Adapter. Anthropic bills input/cache-read/
// cache-write classes separately (usage.input_tokens excludes them).
func (a *AnthropicAdapter) CostBasis(u Usage, m ModelRef, pt PriceTable) (CostBasis, error) {
	if pt.Version == 0 {
		return CostBasis{}, fmt.Errorf("anthropic: no price table for %s/%s", m.Provider, m.Model)
	}
	readRate := pt.CacheReadMicrosPerMTok
	writeRate := pt.CacheWriteMicrosPerMTok
	if readRate == 0 {
		readRate = pt.InputMicrosPerMTok
	}
	if writeRate == 0 {
		writeRate = pt.InputMicrosPerMTok
	}
	amount := micros(u.TokensIn, pt.InputMicrosPerMTok) +
		micros(u.CacheReadTokens, readRate) +
		micros(u.CacheWriteTokens, writeRate) +
		micros(u.TokensOut, pt.OutputMicrosPerMTok)
	currency := pt.Currency
	if currency == "" {
		currency = "USD"
	}
	return CostBasis{Currency: currency, AmountMicros: amount, PriceTableVersion: pt.Version}, nil
}
