package adapter

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Role is the neutral message role set. The IR is deliberately flat: it
// carries exactly what mechanical cross-shape failover translation needs
// (§5.2) — anything a provider cannot express surfaces as
// UntranslatableError and makes that candidate ineligible. Bodies are data
// (§4 umbrella); the IR never records more than the call needs, and the
// redaction hook (§7.4) governs anything emitted.
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

// ToolCall is one assistant-issued tool invocation.
type ToolCall struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Arguments string `json:"arguments"` // JSON object text
}

// Tool is a callable tool exposed to the model.
type Tool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"input_schema,omitempty"` // JSON Schema
}

// Message is one neutral conversation message. Text holds the text
// content; ToolCalls carries assistant-issued calls; ToolCallID ties a
// role=tool message (a result) to the call it answers.
type Message struct {
	Role       Role       `json:"role"`
	Text       string     `json:"text,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// NeutralRequest is the provider-neutral inference shape (the /v1/infer
// body, §5.2) and the translation intermediate for cross-shape failover.
// MaxTokens is required — the §5.4 estimate is prompt_est + max_tokens, so
// adapters refuse to invent a cap (budget integrity).
type NeutralRequest struct {
	// Model is the candidate's model name — the router sets it per
	// failover candidate, overriding whatever the caller asked for (the
	// compiled policy's allowlist governs eligibility, §5.2).
	Model       string    `json:"model"`
	System      string    `json:"system,omitempty"`
	Messages    []Message `json:"messages"`
	Tools       []Tool    `json:"tools,omitempty"`
	MaxTokens   int       `json:"max_tokens"`
	Temperature *float64  `json:"temperature,omitempty"`
	TopP        *float64  `json:"top_p,omitempty"`
	Stop        []string  `json:"stop,omitempty"`
	Stream      bool      `json:"stream,omitempty"`
}

// Validate checks the structural invariants the adapters rely on.
func (n *NeutralRequest) Validate() error {
	if n == nil {
		return ErrUnshappable
	}
	if strings.TrimSpace(n.Model) == "" {
		return fmt.Errorf("%w: empty model", ErrUnshappable)
	}
	if len(n.Messages) == 0 {
		return fmt.Errorf("%w: no messages", ErrUnshappable)
	}
	if n.MaxTokens <= 0 {
		return fmt.Errorf("%w: max_tokens must be positive (budget estimate integrity, §5.4)", ErrUnshappable)
	}
	for i, m := range n.Messages {
		switch m.Role {
		case RoleSystem, RoleUser, RoleAssistant, RoleTool:
		default:
			return fmt.Errorf("%w: message %d role %q", ErrUnshappable, i, m.Role)
		}
		if m.Role == RoleTool && m.ToolCallID == "" {
			return fmt.Errorf("%w: message %d tool result without tool_call_id", ErrUnshappable, i)
		}
	}
	return nil
}

// EstimateTokens is the pre-request prompt estimate for the §5.4
// reservation: a conservative BPE approximation with a 15% safety margin
// (§5.4 point 1). Adapters exposing count-tokens would refine this; none
// of the three compiled-in providers exposes a count endpoint usable
// cross-shape, so the approximation is the estimate of record.
// It counts characters/4 on the serialized message text — deliberately
// pessimistic for non-ASCII payloads because the margin compounds.
func (n *NeutralRequest) EstimateTokens() int64 {
	var chars int
	chars += len(n.System)
	for _, m := range n.Messages {
		chars += len(m.Text) + len(m.ToolCallID)
		for _, tc := range m.ToolCalls {
			chars += len(tc.Name) + len(tc.Arguments) + len(tc.ID)
		}
	}
	for _, t := range n.Tools {
		chars += len(t.Name) + len(t.Description) + len(t.InputSchema)
	}
	est := int64(chars)/4 + int64(len(n.Messages)) + int64(len(n.Tools)) + 8
	return est + est/7 // +15% margin
}
