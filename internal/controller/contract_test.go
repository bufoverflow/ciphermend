package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type contractTransport func(*http.Request) (*http.Response, error)

func (fn contractTransport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

func TestIndependentDigestContractReview(t *testing.T) {
	const program = "VIEW|COPY|SHA384|BASE64URL"
	for _, tc := range []struct {
		name, stop, answer, status string
	}{
		{"match", "end_turn", "CONTRACT_MATCH", "program_accepted"},
		{"mismatch", "end_turn", "CONTRACT_MISMATCH", "contract_deferred"},
		{"defer", "end_turn", "DEFER", "contract_deferred"},
		{"refusal", "refusal", "CONTRACT_MATCH", "refused"},
		{"fallback", "end_turn", "CONTRACT_MATCH", "route_unverified"},
		{"unexpected-program", "end_turn", program, "contract_deferred"},
		{"budget", "end_turn", "CONTRACT_MATCH", "deferred_budget"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, remote, g, st := generationReview(t)
			rate, expected := int64(1), 2
			if tc.name == "budget" {
				// The first quote ($0.98808) fits. Its $0.0506 receipt
				// leaves too little for the second quote.
				rate, expected = 460000, 1
			}
			s.C.Profiles = map[string]model.Profile{"managed": {
				Name: "review-1", Adapter: "anthropic-messages", URL: "https://provider.invalid/messages", MaxCharge: 2148 * rate,
				Messages: &model.MessagesPricing{ChatPricing: model.ChatPricing{
					Enforced: true, MaxPrompt: 2048, MaxCompletion: 100, PromptNanos: rate, CompletionNanos: rate,
				}},
			}}
			var keys []string
			s.ModelClient = &http.Client{Transport: contractTransport(func(req *http.Request) (*http.Response, error) {
				defer req.Body.Close()
				var wire struct {
					Messages []struct{ Role, Content string }
					System   []struct{ Text string }
				}
				if json.NewDecoder(req.Body).Decode(&wire) != nil || len(wire.Messages) != 1 || wire.Messages[0].Role != "user" || len(wire.System) != 1 {
					t.Fatal("expected one isolated model request without history")
				}
				key := req.Header.Get("Idempotency-Key")
				if key == "" || len(keys) >= expected || len(keys) == 1 && keys[0] == key {
					t.Fatal("unexpected duplicate, missing or shared reservation")
				}
				keys = append(keys, key)
				var metadata map[string]string
				payload := wire.Messages[0].Content
				if json.Unmarshal([]byte(payload), &metadata) != nil || strings.Contains(payload, "checksum.mjs") || strings.Contains(payload, "makeDigest") || strings.Contains(payload, "test-key") {
					t.Fatal("unexpected source or credential in model context")
				}
				task, stop, answer := "digest-patch", "end_turn", program
				if len(keys) == 2 {
					task, stop, answer = "verify-contract", tc.stop, tc.answer
					want := map[string]string{"task": task, "program": program, "kind": "digest-patch", "algorithm": "sha384", "encoding": "base64url"}
					if !strings.Contains(wire.System[0].Text, "CONTRACT_MATCH") || !maps.Equal(metadata, want) {
						t.Fatal("second operation does not review the typed program")
					}
				}
				if metadata["task"] != task {
					t.Fatalf("expected %s, got %s", task, metadata["task"])
				}
				body := fmt.Sprintf(`{"id":"msg_%d","model":"review-1","type":"message","role":"assistant","stop_reason":%q,"content":[{"type":"text","text":%q}],"usage":{"input_tokens":100,"output_tokens":10}}`, len(keys), stop, answer)
				if len(keys) == 2 && tc.name == "fallback" {
					body = strings.Replace(body, "review-1", "other-provider", 1)
				}
				return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			run := s.Run
			validations := 0
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				if tc.name != "match" || len(keys) != 2 || j.DigestBench == nil || !j.DigestBench.Copy {
					t.Fatal("reached worker before independent approval of exact program")
				}
				validations++
				res, err := run(ctx, root, j)
				v := worker.OperationCost{NS: 100000, CPU: 100}
				samples := []worker.OperationCost{v, v, v}
				res.DigestCosts = &worker.DigestCosts{DigestBenchmark: *j.DigestBench, Toolchain: res.Toolchain, BeforeBytes: 64, AfterBytes: 64, Cases: []worker.DigestCase{
					{ViewBytes: 1024, BackingBytes: 2048, Batch: 1024, Before: samples, After: samples},
					{ViewBytes: 1 << 20, BackingBytes: 2 << 20, Batch: 8, Before: samples, After: samples},
				}}
				return res, err
			}
			for attempt := 1; attempt <= 2; attempt++ {
				if err := s.review(t.Context(), g, &st); err != nil {
					t.Fatal(err)
				}
				if len(keys) != expected || len(st.Records) != 1 || st.Deferred != (tc.name == "budget") {
					t.Fatalf("requests=%d expected=%d status=%s", len(keys), expected, st.Status)
				}
				if tc.name == "match" {
					if validations != attempt || len(remote.published) != attempt || !remote.published[attempt-1].Ready {
						t.Fatal("cached model decisions must still require fresh worker validation")
					}
				} else if len(remote.published) != 0 || validations != 0 {
					t.Fatal("failed contract review permitted publication or execution")
				}
				for _, rec := range st.Records {
					if rec.ModelState != tc.status {
						t.Fatalf("got model state %s, want %s", rec.ModelState, tc.status)
					}
					if tc.name == "match" && (rec.ContractReview != "match" || rec.Program != program) {
						t.Fatal("missing independent approval")
					}
					if tc.name != "match" && (rec.ContractReview != "not-approved" || rec.Program != "" || rec.State != "needs-review" || rec.Validation != nil || rec.Release == nil || rec.Release.Status != "held") {
						t.Fatal("failed contract review did not hold release")
					}
				}
				period, err := (model.Ledger{DB: s.DB}).Status(g.ID, 1_000_000_000, time.Now())
				spent, reserved := int64(expected)*110*rate, int64(0)
				if tc.name == "fallback" {
					// Usage from an unexpected provider must stay unresolved.
					spent, reserved = 110*rate, 2148*rate
				}
				if err != nil || period.Spent != spent || period.Reserved != reserved {
					t.Fatalf("incorrect model billing %+v, %v", period, err)
				}
			}
		})
	}
}
