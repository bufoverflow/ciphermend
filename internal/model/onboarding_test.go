package model

import (
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOnboardingProviderAllowlist(t *testing.T) {
	for _, name := range []string{"", "offline", "OPENAI", "openai ", "openai\n", "openai@other", "https://api.openai.com", "anthropic/other", "gpt-5.4-mini"} {
		if p, err := OnboardingProfile(name); !errors.Is(err, errProfile) || p != (Profile{}) {
			t.Fatalf("accepted provider %q", name)
		}
	}
	for _, name := range []string{"openai", "anthropic"} {
		p, err := OnboardingProfile(name)
		if err != nil || p.Validate() != nil || p.TokenEnv != "CIPHERMEND_MODEL_KEY" || p.FallbackHeader != "X-Model-Fallback" || p.localMeter() {
			t.Fatalf("invalid provider contract for %s", name)
		}
		other, err := OnboardingProfile(name)
		if err != nil || !reflect.DeepEqual(other, p) || p.Chat != nil && p.Chat == other.Chat || p.Messages != nil && p.Messages == other.Messages {
			t.Fatalf("%s contracts must be stable and independently allocated", name)
		}
	}
}

func TestOnboardingPaidReview(t *testing.T) {
	for _, tc := range []struct {
		provider, endpoint, model, tier, response string
		quote, charge                             int64
	}{
		{
			"openai", "https://api.openai.com/v1/chat/completions", "gpt-5.4-mini-2026-03-17", "default",
			`{"id":"chatcmpl-test","model":"gpt-5.4-mini-2026-03-17","service_tier":"default",
			  "usage":{"prompt_tokens":100,"completion_tokens":8,"total_tokens":108},
			  "choices":[{"finish_reason":"stop","message":{"role":"assistant","content":"VIEW|SHA256|HEX"}}]}`,
			2048*750 + 512*4500, 100*750 + 8*4500,
		},
		{
			"anthropic", "https://api.anthropic.com/v1/messages", "claude-haiku-5-5", "standard_only",
			`{"id":"msg_test","model":"claude-haiku-5-5","type":"message","role":"assistant",
			  "usage":{"input_tokens":100,"output_tokens":8,"service_tier":"standard","speed":"standard"},
			  "stop_reason":"end_turn","content":[{"type":"text","text":"VIEW|SHA256|HEX"}]}`,
			2048*100 + 2048*500, 100*100 + 8*500,
		},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			p, err := OnboardingProfile(tc.provider)
			if err != nil || p.MaxCharge != tc.quote {
				t.Fatal("incorrect reservation", p.MaxCharge, err)
			}
			calls := 0
			response := tc.response
			g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
				calls++
				if req.URL.String() != tc.endpoint || req.Header.Get("Authorization") != "Bearer test-only" {
					t.Fatal("credential route changed")
				}
				var wire struct {
					Model    string
					Messages []chatMessage
					Tier     string `json:"service_tier"`
					ChatMax  int64  `json:"max_completion_tokens"`
					MsgMax   int64  `json:"max_tokens"`
				}
				if err := json.NewDecoder(req.Body).Decode(&wire); err != nil {
					t.Fatal(err)
				}
				want, _ := json.Marshal(digestMetadata())
				if wire.Model != tc.model || wire.Tier != tc.tier || len(wire.Messages) == 0 ||
					wire.Messages[len(wire.Messages)-1] != (chatMessage{Role: "user", Content: string(want)}) {
					t.Fatal("expected only the fixed digest contract on the requested tier")
				}
				if tc.provider == "openai" && wire.ChatMax != 512 || tc.provider == "anthropic" && wire.MsgMax != 2048 {
					t.Fatal("wrong provider output bound")
				}
				return chatReply(response)
			})
			g.Profile = p
			for _, src := range []map[string]string{sourceInput(), goSourceInput(), tsSourceInput("tsx"), pythonSourceInput()} {
				if _, err := g.Review(t.Context(), 1, tc.quote, "source", src); !errors.Is(err, errProfile) || calls != 0 {
					t.Fatal("hosted profile admitted a source request")
				}
			}
			if _, err := g.Review(t.Context(), 1, tc.quote-1, "eligible", digestMetadata()); !errors.Is(err, ErrDeferred) || calls != 0 {
				t.Fatal("underfunded dispatch", err)
			}
			for range 2 {
				r, err := g.Review(t.Context(), 1, tc.quote, "eligible", digestMetadata())
				if err != nil || calls != 1 || r.Note != "VIEW|SHA256|HEX" || r.Charge == nil || *r.Charge != tc.charge {
					t.Fatal("failed settlement or replay", r, err)
				}
			}
			// Never apply the standard rate to a missing or upgraded service tier.
			for i, tier := range []string{"", `"service_tier":"priority",`} {
				response = strings.NewReplacer(`"service_tier":"default",`, tier, `"service_tier":"standard",`, tier).Replace(tc.response)
				id := int64(i + 2)
				for range 2 {
					r, err := g.Review(t.Context(), id, tc.quote, "unknown", digestMetadata())
					if !errors.Is(err, ErrPending) || calls != i+2 || r.Note != "" {
						t.Fatal("unverified tier settled or redispatched", r, err)
					}
				}
				period, err := g.Ledger.Status(id, tc.quote, time.Now())
				if err != nil || period.Reserved != tc.quote || period.Spent != 0 {
					t.Fatal("unverified tier lost its reservation", period, err)
				}
			}
		})
	}
}
