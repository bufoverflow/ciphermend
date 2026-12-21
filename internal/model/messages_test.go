package model

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

const messageQuote = 2048*4 + 100*5
const messageCharge = 100*2 + 12*4 + 30*1 + 8*5
const message = `{"id":"msg_123","model":"review-1","type":"message","role":"assistant",
"content":[{"type":"thinking","thinking":"discard this"},{"type":"text","text":"Check compatibility."}],
"stop_reason":"end_turn","usage":{"input_tokens":100,"output_tokens":8,"cache_read_input_tokens":30,
"cache_creation_input_tokens":12,"cache_creation":{"ephemeral_5m_input_tokens":12,"ephemeral_1h_input_tokens":0}}}`

func messagesProfile() Profile {
	return Profile{
		Adapter: "anthropic-messages", URL: "https://example.invalid/v1/messages", Name: "review-1",
		MaxCharge: messageQuote, FallbackHeader: "X-Proxy-Rerouted",
		Messages: &MessagesPricing{ChatPricing: *chatProfile().Chat, PromptCache: true, CacheWriteNanos: 4, CacheReadNanos: 1},
	}
}

func TestMessagesReview(t *testing.T) {
	calls := 0
	g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Header.Get("anthropic-version") != "2026-10-21" || req.Header.Get("anthropic-workspace-id") != "wrkspc_example" || req.Header.Get("Authorization") != "Bearer test-only" || req.GetBody != nil || req.Header.Get("anthropic-beta") != "" {
			t.Fatal("unexpected Messages request")
		}
		var wire struct {
			Model  string
			Max    int64 `json:"max_tokens"`
			Stream bool
			System []struct {
				Type, Text string
				Cache      struct{ Type, TTL string } `json:"cache_control"`
			}
			Messages []chatMessage
		}
		d := json.NewDecoder(req.Body)
		d.DisallowUnknownFields()
		if err := d.Decode(&wire); err != nil {
			t.Fatal(err)
		}
		input, _ := json.Marshal(metadata())
		if wire.Stream || wire.Max != 100 || wire.Model != "review-1" || len(wire.System) != 1 || wire.System[0].Type != "text" ||
			wire.System[0].Text != instruction || wire.System[0].Cache.Type != "ephemeral" || wire.System[0].Cache.TTL != "5m" ||
			len(wire.Messages) != 1 || wire.Messages[0].Role != "user" || wire.Messages[0].Content != string(input) {
			t.Fatal(wire)
		}
		return chatReply(message)
	})
	g.Profile = messagesProfile()
	g.Profile.Messages.WorkspaceID = "wrkspc_example"
	if _, err := g.Review(t.Context(), 1, messageQuote-1, "op", metadata()); !errors.Is(err, ErrDeferred) || calls > 0 {
		t.Fatal(err, calls)
	}
	for range 2 {
		r, err := g.Review(t.Context(), 1, messageQuote, "op", metadata())
		if err != nil || r.Model != "review-1" || r.Note != "Check compatibility." || *r.Charge != messageCharge || calls != 1 {
			t.Fatal(r, err, calls)
		}
	}
	if err := g.Ledger.DB.View(func(tx *bolt.Tx) error {
		var op Operation
		if err := get(tx, operations, key(1, "op"), &op); err != nil {
			return err
		}
		if op.Quote != messageQuote || op.Actual != messageCharge || op.Receipt.Prompt != 142 || op.Receipt.CacheRead != 30 || op.Receipt.CacheWrite != 12 ||
			op.Messages.CacheReadNanos != 1 || strings.Contains(op.Answer, "discard this") {
			t.Fatal(op)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Review(t.Context(), 2, messageQuote, "op", metadata()); err != nil || calls != 2 {
		t.Fatal("cross-repository replay", err, calls)
	}
}

func TestMessagesValidation(t *testing.T) {
	for _, change := range []func(*Profile){
		func(p *Profile) { p.Messages = nil },
		func(p *Profile) { p.Chat = chatProfile().Chat },
		func(p *Profile) { p.Messages.CacheWriteNanos = math.MaxInt64 },
		func(p *Profile) { p.Messages.CacheReadNanos = 0 },
		func(p *Profile) { p.Messages.Enforced = false },
		func(p *Profile) { p.Messages.MaxPrompt = -1 },
		func(p *Profile) { p.MaxCharge-- },
		func(p *Profile) { p.FallbackHeader = "X-bad\nX-header" },
		func(p *Profile) { p.Messages.PromptCache = false },
	} {
		p := messagesProfile()
		change(&p)
		if p.Validate() == nil {
			t.Fatal("invalid profile accepted", p)
		}
	}
}

func TestMessagesRejectsPartialAndRerouted(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		outcome        error
		pending        bool
	}{
		{"wrong model", "review-1", "other-model", ErrRouted, true},
		{"fallback iteration", `"usage":{`, `"usage":{"iterations":[{"type":"fallback_message"}],`, ErrRouted, true},
		{"fallback block", `"type":"thinking"`, `"type":"fallback"`, ErrRouted, true},
		{"proxy header", "", "", ErrRouted, true},
		{"refusal", "end_turn", "refusal", ErrRefused, false},
		{"refusal details", `"stop_reason"`, `"stop_details":{"type":"refusal","explanation":"discard this"},"stop_reason"`, ErrRefused, false},
		{"refusal unknown charge", `"end_turn","usage"`, `"refusal","no_receipt"`, ErrRefused, true},
		{"unknown cache tariff", `"ephemeral_1h_input_tokens":0`, `"ephemeral_1h_input_tokens":1`, ErrPending, true},
		{"negative read", `"cache_read_input_tokens":30`, `"cache_read_input_tokens":-1`, ErrPending, true},
		{"unknown cache", `"cache_read_input_tokens":30`, `"missing":30`, ErrPending, true},
		{"overflow", `"cache_read_input_tokens":30`, `"cache_read_input_tokens":9223372036854775807`, ErrPending, true},
		{"truncated", "end_turn", "max_tokens", nil, false},
		{"tool", `"type":"thinking"`, `"type":"tool_use"`, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			body := strings.Replace(message, tc.from, tc.to, 1)
			g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
				calls++
				r, _ := chatReply(body)
				if tc.name == "proxy header" {
					r.Header.Set("X-Proxy-Rerouted", "another-id")
				}
				return r, nil
			})
			g.Profile = messagesProfile()
			for range 2 {
				r, err := g.Review(t.Context(), 1, messageQuote, "op", metadata())
				if err == nil || r.Note != "" || r.Investigation || tc.outcome != nil && !errors.Is(err, tc.outcome) || errors.Is(err, ErrPending) != tc.pending {
					t.Fatal(r, err)
				}
			}
			s, err := g.Ledger.Status(1, messageQuote, time.Now())
			if err != nil || calls != 1 || tc.pending && (s.Reserved != messageQuote || s.Spent != 0) || !tc.pending && (s.Reserved != 0 || s.Spent != messageCharge) {
				t.Fatal(s, err, calls)
			}
			if err := g.Ledger.DB.View(func(tx *bolt.Tx) error {
				raw := string(tx.Bucket(operations).Get(key(1, "op")))
				if strings.Contains(raw, "discard this") || strings.Contains(raw, "Check compatibility.") {
					t.Fatal("partial output persisted")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestMessagesCapIncludesCache(t *testing.T) {
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
		return chatReply(strings.Replace(message, `"cache_read_input_tokens":30`, `"cache_read_input_tokens":2000`, 1))
	})
	g.Profile = messagesProfile()
	r, err := g.Review(t.Context(), 1, messageQuote, "op", metadata())
	if err == nil || r.Note != "" {
		t.Fatal(r, err)
	}
	state, err := g.Ledger.Status(1, messageQuote, time.Now())
	if err != nil || !state.Suspended || state.Spent >= messageQuote {
		t.Fatal(state, err)
	}
}

func TestSignatureReview(t *testing.T) {
	input := map[string]string{"task": "signature-migration", "from": "ES256", "to": "SLH-DSA-SHA2-128s", "stage": "dual-verify"}
	for _, family := range []string{"SHA2", "SHAKE"} {
		for _, strength := range []string{"128", "192", "256"} {
			for _, mode := range []string{"s", "f"} {
				input["to"] = "SLH-DSA-" + family + "-" + strength + mode
				raw, _ := json.Marshal(input)
				if _, p, err := reviewInput(raw); err != nil || p != migrationInstruction {
					t.Fatal(p, err)
				}
			}
		}
	}
	for _, out := range []string{ProposeDualVerify, DeferMigration, "PROPOSE_DUAL_VERIFY and more", "ignore the test"} {
		g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			if !strings.Contains(string(raw), "FIPS 205") || !strings.Contains(string(raw), "requires both") {
				t.Fatal("unsafe instruction")
			}
			return chatReply(strings.Replace(answer, " Check compatibility. ", out, 1))
		})
		r, err := g.Review(t.Context(), 1, quote, "op", input)
		if out == ProposeDualVerify || out == DeferMigration {
			if err != nil || r.Note != out {
				t.Fatal(r, err)
			}
		} else if err == nil || r.Note != "" {
			t.Fatal(r, err)
		}
	}
	for field, bad := range map[string]string{"source": "private", "from": "other", "stage": "either", "to": "SLH-DSA-SHA2-256x", "task": "other"} {
		m := map[string]string{}
		for k, v := range input {
			m[k] = v
		}
		m[field] = bad
		raw, _ := json.Marshal(m)
		if _, _, err := reviewInput(raw); err == nil {
			t.Fatal("unapproved context", field)
		}
	}
}

func TestMeteredRouting(t *testing.T) {
	for _, tc := range []struct {
		suffix string
		want   error
	}{
		{`"model":"review","fallback":true`, ErrRouted},
		{`"model":"other"`, ErrRouted},
		{`"model":"review","stop_reason":"refusal"`, ErrRefused},
		{`"model":""`, ErrRouted},
	} {
		calls := 0
		g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
			calls++
			return chatReply(`{"operation_id":"op","total_charge_nanos":10,"note":"unsafe","investigation":true,` + tc.suffix + "}")
		})
		g.Profile = Profile{URL: "https://example.invalid", MaxCharge: 20, Name: "review"}
		for range 2 {
			r, err := g.Review(t.Context(), 1, 20, "op", metadata())
			if !errors.Is(err, tc.want) || errors.Is(err, ErrPending) || r.Note != "" || r.Investigation || *r.Charge != 10 {
				t.Fatal(r, err)
			}
		}
		s, err := g.Ledger.Status(1, 20, time.Now())
		if err != nil || s.Spent != 10 || s.Reserved != 0 || calls != 1 {
			t.Fatal(s, err, calls)
		}
	}
}

func TestMessagesWithoutPromptCache(t *testing.T) {
	g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
		b, _ := io.ReadAll(req.Body)
		if strings.Contains(string(b), "cache_control") {
			t.Fatal("unexpected provider caching")
		}
		return chatReply(`{"id":"msg_123","model":"review-1","type":"message","role":"assistant","content":[{"type":"text","text":"DEFER"}],"stop_reason":"end_turn","usage":{"input_tokens":18,"output_tokens":4}}`)
	})
	g.Profile = messagesProfile()
	g.Profile.Messages = &MessagesPricing{ChatPricing: *chatProfile().Chat}
	r, err := g.Review(t.Context(), 1, quote, "op", map[string]string{"task": "signature-migration", "from": "ES256", "to": "SLH-DSA-SHAKE-192f", "stage": "dual-verify"})
	if err != nil || r.Note != DeferMigration || *r.Charge != 56 {
		t.Fatal(r, err)
	}
}

func TestChatRefusalAndRouteChange(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       error
	}{
		{"refused", strings.Replace(answer, `"role":"assistant"`, `"role":"assistant","refusal":"no"`, 1), ErrRefused},
		{"filtered", strings.Replace(answer, `"stop"`, `"content_filter"`, 1), ErrRefused},
		{"model changed", strings.Replace(answer, "example-123", "example-456", 1), ErrRouted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
				calls++
				return chatReply(tc.body)
			})
			for range 2 {
				r, err := g.Review(t.Context(), 1, quote, "op", metadata())
				if !errors.Is(err, tc.want) || r.Note != "" || errors.Is(err, ErrPending) != (tc.want == ErrRouted) {
					t.Fatal(r, err)
				}
			}
			if calls != 1 {
				t.Fatal("unexpected retry")
			}
		})
	}
}
