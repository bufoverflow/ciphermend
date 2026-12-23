package model

import (
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"regexp"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// ChatPricing is an operator contract. The endpoint must enforce both limits
// and have no billable feature outside the two token counters in the receipt.
type ChatPricing struct {
	MaxPrompt       int64 `json:"max_prompt_tokens"`
	MaxCompletion   int64 `json:"max_completion_tokens"`
	PromptNanos     int64 `json:"prompt_nanos_per_token"`
	CompletionNanos int64 `json:"completion_nanos_per_token"`
	Enforced        bool  `json:"enforced_token_only_billing"`
	StandardOnly    bool  `json:"standard_tier_only,omitempty"`
}

type TokenReceipt struct {
	ID         string `json:"id"`
	Prompt     int64  `json:"prompt_tokens"`
	Completion int64  `json:"completion_tokens"`
	CacheWrite int64  `json:"cache_write_tokens,omitempty"`
	CacheRead  int64  `json:"cache_read_tokens,omitempty"`
}

var (
	operationID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	modelName   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$`)
	workspaceID = regexp.MustCompile(`^wrkspc_[A-Za-z0-9_-]{1,128}$`)
	advisoryID  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$`)
	errProfile  = errors.New("invalid model endpoint, adapter or charge bound")
)

// Validate checks operator settings only. Credentials are resolved separately.
func (p Profile) Validate() error {
	u, err := url.Parse(p.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		!modelName.MatchString(p.Name) || p.MaxCharge <= 0 || p.FallbackHeader != "" && !headerName.MatchString(p.FallbackHeader) {
		return errProfile
	}
	switch p.Adapter {
	case "", "metered":
		if p.Chat != nil || p.Messages != nil {
			return errProfile
		}
	case "chat-completions":
		c := p.Chat
		if p.Messages != nil || !c.valid() {
			return errProfile
		}
		if quote, ok := c.charge(c.MaxPrompt, c.MaxCompletion); !ok || quote > p.MaxCharge {
			return errProfile
		}
	case "anthropic-messages":
		if p.Chat != nil || p.Messages == nil || p.Messages.WorkspaceID != "" && !workspaceID.MatchString(p.Messages.WorkspaceID) {
			return errProfile
		}
		if quote, ok := p.Messages.quote(); !ok || quote > p.MaxCharge {
			return errProfile
		}
	default:
		return errProfile
	}
	return nil
}

func (c *ChatPricing) valid() bool {
	return c != nil && c.Enforced && c.MaxPrompt >= 1 && c.MaxPrompt <= 65536 && c.MaxCompletion >= 1 && c.MaxCompletion <= 4096
}

// Use integer nanodollars for both reservations and receipts. Check every
// product before multiplication, including provider-reported overages.
func (c ChatPricing) charge(prompt, completion int64) (int64, bool) {
	if c.PromptNanos <= 0 || c.CompletionNanos <= 0 || prompt <= 0 || completion < 0 || prompt > math.MaxInt64/c.PromptNanos {
		return 0, false
	}
	input := prompt * c.PromptNanos
	if completion > (math.MaxInt64-input)/c.CompletionNanos {
		return 0, false
	}
	return input + completion*c.CompletionNanos, true
}

func (c *ChatPricing) exceeded(r *TokenReceipt) bool {
	return c != nil && r != nil && (r.Prompt > c.MaxPrompt || r.Completion > c.MaxCompletion)
}

// Restrict the wire format to the same public module set as the OSV adapter.
// Never forward arbitrary input, URLs, source paths, descriptions or messages.
func advisoryMetadata(data []byte) ([]byte, error) {
	var fields map[string]string
	bad := errors.New("expected public advisory coordinates only")
	if json.Unmarshal(data, &fields) != nil || len(fields) != 4 || !advisoryID.MatchString(fields["advisory"]) {
		return nil, bad
	}
	name, from, to := fields["module"], fields["from"], fields["to"]
	if inventory.SupportedNPM(name) {
		a, b := "v"+from, "v"+to
		if len(a) > 64 || len(b) > 64 || semver.Canonical(a) != a || semver.Canonical(b) != b || semver.Prerelease(a) != "" || semver.Prerelease(b) != "" || semver.Compare(a, b) >= 0 {
			return nil, bad
		}
		return json.Marshal(fields)
	}
	switch name {
	case "golang.org/x/crypto", "filippo.io/edwards25519", "github.com/cloudflare/circl",
		"github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5", "github.com/ProtonMail/go-crypto":
	default:
		return nil, bad
	}
	if module.Check(name, from) != nil || module.Check(name, to) != nil || len(from) > 128 || len(to) > 128 ||
		semver.Canonical(from) != from || semver.Canonical(to) != to || semver.Compare(from, to) >= 0 {
		return nil, bad
	}
	return json.Marshal(fields)
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model      string        `json:"model"`
	Messages   []chatMessage `json:"messages"`
	Completion int64         `json:"max_completion_tokens"`
	Stream     bool          `json:"stream"`
	Store      bool          `json:"store"`
	Tier       string        `json:"service_tier,omitempty"`
}

func (p Profile) chatRequest(data []byte, prompt string) ([]byte, error) {
	req := chatRequest{Model: p.Name, Completion: p.Chat.MaxCompletion, Messages: []chatMessage{
		{Role: "system", Content: prompt},
		{Role: "user", Content: string(data)},
	}}
	if p.Chat.StandardOnly {
		// Omitting this lets a project-wide priority setting override pricing.
		req.Tier = "default"
	}
	body, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	// Deliberately overcount every UTF-8 byte of the wire request plus
	// framing. Admission still reserves the full enforced provider cap.
	if int64(len(body))+256 > p.Chat.MaxPrompt {
		return nil, errors.New("prompt exceeds operator bound")
	}
	return body, nil
}

func (p Profile) chatResponse(operation string, data []byte) (Response, *TokenReceipt, error) {
	var wire struct {
		ID, Model string
		Tier      string `json:"service_tier"`
		Usage     struct {
			Prompt     *int64 `json:"prompt_tokens"`
			Completion *int64 `json:"completion_tokens"`
			Total      *int64 `json:"total_tokens"`
		}
		Choices []struct {
			Finish  string `json:"finish_reason"`
			Message struct {
				Role, Content, Refusal string
				Tools                  []json.RawMessage `json:"tool_calls"`
				Function               *json.RawMessage  `json:"function_call"`
			}
		}
	}
	if json.Unmarshal(data, &wire) != nil || !operationID.MatchString(wire.ID) || wire.Model != p.Name ||
		p.Chat.StandardOnly && wire.Tier != "default" {
		return Response{}, nil, ErrPending
	}
	u := wire.Usage
	if u.Prompt == nil || u.Completion == nil || u.Total == nil {
		return Response{}, nil, ErrPending
	}
	cost, ok := p.Chat.charge(*u.Prompt, *u.Completion)
	if !ok || *u.Total != *u.Prompt+*u.Completion {
		return Response{}, nil, ErrPending
	}
	receipt := &TokenReceipt{ID: wire.ID, Prompt: *u.Prompt, Completion: *u.Completion}
	reply := Response{Operation: operation, Charge: &cost}
	if len(wire.Choices) == 1 {
		choice := wire.Choices[0]
		m := choice.Message
		if choice.Finish == "stop" && m.Role == "assistant" && m.Refusal == "" && len(m.Tools) == 0 && m.Function == nil {
			reply.Note = m.Content
		}
	}
	return reply, receipt, nil
}
