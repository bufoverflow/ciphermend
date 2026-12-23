package model

import (
	"encoding/json"
	"errors"
	"math"
)

// MessagesPricing covers a single, non-streaming Messages request. The operator
// must enforce the total input cap including both cache counters.
type MessagesPricing struct {
	ChatPricing
	WorkspaceID     string `json:"workspace_id,omitempty"`
	PromptCache     bool   `json:"prompt_cache,omitempty"`
	CacheWriteNanos int64  `json:"cache_write_nanos_per_token,omitempty"`
	CacheReadNanos  int64  `json:"cache_read_nanos_per_token,omitempty"`
}

func (m MessagesPricing) quote() (int64, bool) {
	c := m.ChatPricing
	if !c.valid() || c.PromptNanos <= 0 {
		return 0, false
	}
	if m.PromptCache {
		if m.CacheWriteNanos <= 0 || m.CacheReadNanos <= 0 {
			return 0, false
		}
		c.PromptNanos = max(c.PromptNanos, m.CacheWriteNanos, m.CacheReadNanos)
	} else if m.CacheWriteNanos != 0 || m.CacheReadNanos != 0 {
		return 0, false
	}
	return c.charge(c.MaxPrompt, c.MaxCompletion)
}

func (p Profile) messagesRequest(data []byte, prompt string) ([]byte, error) {
	system := map[string]any{"type": "text", "text": prompt}
	if p.Messages.PromptCache {
		// Only cache the fixed, non-repository instruction. Do not pad short
		// requests to a model's minimum prefix length.
		system["cache_control"] = map[string]string{"type": "ephemeral", "ttl": "5m"}
	}
	req := map[string]any{
		"model": p.Name, "max_tokens": p.Messages.MaxCompletion, "stream": false,
		"system": []any{system}, "messages": []chatMessage{{Role: "user", Content: string(data)}},
	}
	if p.Messages.StandardOnly {
		req["service_tier"] = "standard_only"
	}
	body, err := json.Marshal(req)
	if err != nil || int64(len(body))+256 > p.Messages.MaxPrompt {
		return nil, errors.New("prompt exceeds operator bound")
	}
	return body, nil
}

type messagesUsage struct {
	Input    *int64 `json:"input_tokens"`
	Output   *int64 `json:"output_tokens"`
	Writes   *int64 `json:"cache_creation_input_tokens"`
	Reads    *int64 `json:"cache_read_input_tokens"`
	Creation *struct {
		Short int64 `json:"ephemeral_5m_input_tokens"`
		Long  int64 `json:"ephemeral_1h_input_tokens"`
	} `json:"cache_creation"`
	ToolUse    map[string]int64  `json:"server_tool_use"`
	Iterations []json.RawMessage `json:"iterations"`
	Tier       string            `json:"service_tier"`
	Speed      string            `json:"speed"`
}

func (p MessagesPricing) cost(u messagesUsage, r *TokenReceipt) (int64, bool) {
	if u.Input == nil || u.Output == nil || len(u.Iterations) > 0 ||
		(p.StandardOnly || u.Tier != "") && u.Tier != "standard" || u.Speed != "" && u.Speed != "standard" {
		return 0, false
	}
	for _, n := range u.ToolUse {
		if n != 0 {
			return 0, false
		}
	}
	if p.PromptCache && (u.Reads == nil || u.Writes == nil) {
		return 0, false
	}
	if u.Reads != nil {
		r.CacheRead = *u.Reads
	}
	if u.Writes != nil {
		r.CacheWrite = *u.Writes
	}
	if u.Creation != nil && (u.Creation.Long != 0 || u.Creation.Short != r.CacheWrite) {
		return 0, false
	}
	r.Completion = *u.Output
	// All rates on nonzero counts must be positive. This also bounds the
	// combined input counter by the checked nanodollar sum.
	var total int64
	for _, pair := range [][2]int64{
		{*u.Input, p.PromptNanos}, {r.CacheWrite, p.CacheWriteNanos},
		{r.CacheRead, p.CacheReadNanos}, {r.Completion, p.CompletionNanos},
	} {
		n, rate := pair[0], pair[1]
		if n == 0 {
			continue
		}
		if n < 0 || rate <= 0 || n > (math.MaxInt64-total)/rate {
			return 0, false
		}
		total += n * rate
	}
	r.Prompt = *u.Input + r.CacheRead + r.CacheWrite
	return total, r.Prompt > 0
}

func (p Profile) messagesResponse(operation string, data []byte) (Response, *TokenReceipt, error) {
	var wire struct {
		ID, Model, Type, Role string
		Stop                  string `json:"stop_reason"`
		Content               []struct{ Type, Text string }
		Usage                 messagesUsage
	}
	if json.Unmarshal(data, &wire) != nil || !operationID.MatchString(wire.ID) ||
		wire.Model != p.Name || wire.Type != "message" || wire.Role != "assistant" {
		return Response{}, nil, ErrPending
	}
	receipt := &TokenReceipt{ID: wire.ID}
	cost, ok := p.Messages.cost(wire.Usage, receipt)
	if !ok {
		return Response{}, nil, ErrPending
	}
	reply := Response{Operation: operation, Charge: &cost}
	if wire.Stop == "end_turn" && len(wire.Content) > 0 {
		// Some models prepend thinking blocks. Only a single final text
		// block is eligible, and reasoning is never copied to the ledger.
		last := len(wire.Content) - 1
		for _, b := range wire.Content[:last] {
			if b.Type != "thinking" && b.Type != "redacted_thinking" {
				return reply, receipt, nil
			}
		}
		if wire.Content[last].Type == "text" {
			reply.Note = wire.Content[last].Text
		}
	}
	return reply, receipt, nil
}
