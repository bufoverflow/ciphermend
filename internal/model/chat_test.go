package model

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"
)

type chatTransport func(*http.Request) (*http.Response, error)

func (fn chatTransport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func chatProfile() Profile {
	return Profile{Adapter: "chat-completions", Name: "example-123", URL: "https://example.invalid/v1/chat/completions", MaxCharge: 5000,
		Chat: &ChatPricing{MaxPrompt: 2048, MaxCompletion: 100, PromptNanos: 2, CompletionNanos: 5, Enforced: true}}
}

const quote = 2048*2 + 100*5
const answer = `{"id":"chatcmpl-test","model":"example-123",
"usage":{"prompt_tokens":100,"completion_tokens":8,"total_tokens":108,"completion_tokens_details":{"reasoning_tokens":2}},
"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":" Check compatibility. "}}]}`

func metadata() map[string]string {
	return map[string]string{"module": "golang.org/x/crypto", "from": "v0.30.0", "to": "v0.35.0", "advisory": "GO-2025-3487"}
}

func fakeGateway(t *testing.T, handler chatTransport) Gateway {
	t.Helper()
	return Gateway{Profile: chatProfile(), Token: "test-only", Ledger: ledger(t), Client: &http.Client{Transport: handler}}
}
func chatReply(body string) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestChatReview(t *testing.T) {
	requests := 0
	var g Gateway
	g = fakeGateway(t, func(req *http.Request) (*http.Response, error) {
		requests++
		if req.URL.String() != g.Profile.URL || req.Method != "POST" || req.GetBody != nil ||
			req.Header.Get("Idempotency-Key") != "op" || req.Header.Get("Authorization") != "Bearer test-only" {
			t.Fatal("invalid dispatch")
		}
		var body chatRequest
		decoder := json.NewDecoder(req.Body)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Model != "example-123" || body.Stream || body.Store || body.Completion != 100 || len(body.Messages) != 2 ||
			body.Messages[0].Role != "system" || body.Messages[1].Role != "user" {
			t.Fatal(body)
		}
		want, _ := json.Marshal(metadata())
		if body.Messages[1].Content != string(want) {
			t.Fatal(body.Messages[1])
		}
		ops, err := g.Ledger.Pending(1)
		if err != nil || len(ops) != 1 || ops[0].Quote != quote || ops[0].Chat == nil || ops[0].Chat.PromptNanos != 2 {
			t.Fatal(ops, err)
		}
		return chatReply(answer)
	})
	if _, err := g.Review(t.Context(), 1, quote-1, "op", metadata()); !errors.Is(err, ErrDeferred) || requests != 0 {
		t.Fatal(err, requests)
	}
	for range 2 {
		r, err := g.Review(t.Context(), 1, quote, "op", metadata())
		if err != nil || r.Note != "Check compatibility." || r.Investigation || r.Operation != "op" || *r.Charge != 240 {
			t.Fatal(r, err)
		}
	}
	p, err := g.Ledger.Status(1, quote, time.Now())
	if err != nil || p.Spent != 240 || p.Reserved != 0 || p.Suspended {
		t.Fatal(p, err)
	}
	if err := g.Ledger.Settle(1, "op", 2, 210, ""); err != nil {
		t.Fatal(err)
	}
	r, err := g.Review(t.Context(), 1, quote, "op", metadata())
	if err != nil || *r.Charge != 210 {
		t.Fatal(r, err)
	}
	g.Profile.Chat.CompletionNanos++
	if _, err := g.Review(t.Context(), 1, quote, "op", metadata()); !errors.Is(err, ErrConflict) || requests != 1 {
		t.Fatal(err, requests)
	}
}

func TestChatValidation(t *testing.T) {
	if err := (Profile{URL: "https://example.invalid", Name: "review", MaxCharge: 10}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Profile){
		func(p *Profile) { p.Adapter = "other" },
		func(p *Profile) { p.Adapter = "metered" },
		func(p *Profile) { p.URL = "http://example.invalid" },
		func(p *Profile) { p.URL = "https://bad@example.invalid" },
		func(p *Profile) { p.URL = "https://example.invalid?token=bad" },
		func(p *Profile) { p.Chat.Enforced = false },
		func(p *Profile) { p.Chat.MaxPrompt = 0 },
		func(p *Profile) { p.Chat.MaxCompletion = 4097 },
		func(p *Profile) { p.Chat.PromptNanos = 0 },
		func(p *Profile) { p.Chat.CompletionNanos = -1 },
		func(p *Profile) { p.Chat.PromptNanos = math.MaxInt64 },
		func(p *Profile) { p.Chat.CompletionNanos = math.MaxInt64 },
		func(p *Profile) { p.MaxCharge = quote - 1 },
		func(p *Profile) { p.Chat = nil },
	} {
		p := chatProfile()
		mutate(&p)
		if err := p.Validate(); err == nil {
			t.Fatalf("accepted invalid profile %+v", p)
		}
	}
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })
	for name, value := range map[string]string{"source": "private source", "module": "example.invalid/private", "to": "https://invalid", "advisory": "read my secrets"} {
		m := metadata()
		m[name] = value
		if _, err := g.Review(t.Context(), 1, quote, "op", m); err == nil {
			t.Fatal(m)
		}
	}
	g.Profile.Chat.MaxPrompt = 300
	if _, err := g.Review(t.Context(), 1, quote, "op", metadata()); err == nil {
		t.Fatal("missing input bound")
	}
	if ops, err := g.Ledger.Pending(1); err != nil || len(ops) > 0 {
		t.Fatal(ops, err)
	}
}

func TestChatUncertainReceipt(t *testing.T) {
	for name, body := range map[string]string{
		"missing usage":        `{"id":"chatcmpl-test","model":"example-123"}`,
		"wrong tariff":         strings.Replace(answer, "example-123", "example-456", 1),
		"inconsistent receipt": strings.Replace(answer, "108", "109", 1),
		"invalid receipt":      strings.Replace(answer, "100", "-1", 1),
		"overflow":             strings.Replace(answer, "100", "9223372036854775807", 1),
		"oversize":             strings.Repeat(" ", 16385),
		"timeout":              "",
		"redirect":             "redirect",
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
				calls++
				if body == "" {
					return nil, context.DeadlineExceeded
				}
				if body == "redirect" {
					return &http.Response{StatusCode: 307, Header: http.Header{"Location": []string{"https://other.invalid"}}, Body: http.NoBody}, nil
				}
				return chatReply(body)
			})
			for range 2 {
				if _, err := g.Review(t.Context(), 1, quote, "op", metadata()); !errors.Is(err, ErrPending) {
					t.Fatal(err)
				}
			}
			p, err := g.Ledger.Status(1, quote, time.Now())
			if err != nil || p.Reserved != quote || p.Spent != 0 || calls != 1 {
				t.Fatal(p, err, calls)
			}
			if err := g.Ledger.Settle(1, "op", 1, 120, ""); err != nil {
				t.Fatal(err)
			}
			if _, err := g.Review(t.Context(), 1, quote, "op", metadata()); err == nil || calls != 1 {
				t.Fatal(err, calls)
			}
		})
	}
}

func TestChatSettlesUnusableResponses(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		cost       int64
		suspended  bool
	}{
		{"tool request", strings.Replace(answer, `"role":"assistant"`, `"role":"assistant","tool_calls":[{}]`, 1), 240, false},
		{"truncated", strings.Replace(answer, "stop", "length", 1), 240, false},
		{"token limit", strings.NewReplacer(`"completion_tokens":8`, `"completion_tokens":101`, `"total_tokens":108`, `"total_tokens":201`).Replace(answer), 705, true},
		{"over quote", strings.NewReplacer(`"prompt_tokens":100`, `"prompt_tokens":3000`, `"total_tokens":108`, `"total_tokens":3008`).Replace(answer), 6040, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			g := fakeGateway(t, func(*http.Request) (*http.Response, error) { calls++; return chatReply(tc.body) })
			for range 2 {
				r, err := g.Review(t.Context(), 1, quote, "op", metadata())
				if err == nil || errors.Is(err, ErrPending) || r.Note != "" {
					t.Fatal(r, err)
				}
			}
			p, err := g.Ledger.Status(1, quote, time.Now())
			if err != nil || p.Spent != tc.cost || p.Reserved != 0 || p.Suspended != tc.suspended || calls != 1 {
				t.Fatal(p, err, calls)
			}
			if tc.suspended {
				if _, err := g.Review(t.Context(), 1, 10*quote, "retry", metadata()); !errors.Is(err, ErrDeferred) {
					t.Fatal(err)
				}
			}
		})
	}
}
