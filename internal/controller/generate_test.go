package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func generationReview(t *testing.T) (*Service, *testRemote, Grant, State) {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../../examples/generation")); err != nil {
		t.Fatal(err)
	}
	cfg := "version: 1\nexecution: {backend: hosted}\nmodel: {profile: managed}\nbudget: {monthly_usd: '1.00'}\nvalidation: {javascript: node}\n"
	if err := os.WriteFile(filepath.Join(root, config.Path), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	// jsReview wraps setupReview with a local snapshot and a Node worker double.
	s, remote, st := jsReview(t, root, "")
	g := s.Grants[1]
	g.Profile, g.providerToken, g.Ceiling = "managed", "test-key", "1.00"
	b, err := os.ReadFile("../../docs/examples/goals.json")
	if err != nil {
		t.Fatal(err)
	}
	g.goals, err = repair.LoadGoals(b)
	if err != nil || len(g.goals) != 1 {
		t.Fatalf("invalid example goal: %v", err)
	}
	g.goals[0].RequireModel = true
	return s, remote, g, st
}

func TestGatedDigestGeneration(t *testing.T) {
	const program = "VIEW|COPY|SHA384|BASE64URL"
	const source = "checksum.mjs"
	const selected = "makeDigest('sha384').update(new Uint8Array(input)).digest('base64url')"
	for _, tc := range []struct {
		name, stop, decision, status string
	}{
		{"validated", "end_turn", program, "program_accepted"},
		{"missing measurements", "end_turn", program, "program_accepted"},
		{"missing regression", "end_turn", program, "program_accepted"},
		{"changed files", "end_turn", program, "program_accepted"},
		{"refused", "refusal", program, "refused"},
		{"wrong algorithm", "end_turn", "VIEW|COPY|SHA256|BASE64URL", "generation_deferred"},
		{"wrong encoding", "end_turn", "VIEW|COPY|SHA384|HEX", "generation_deferred"},
		{"deferred", "end_turn", model.DeferDigest, "generation_deferred"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, remote, g, st := generationReview(t)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				attempt := calls.Add(1)
				var wire struct{ Messages []struct{ Content string } }
				meta := `{"algorithm":"sha384","encoding":"base64url","input":"uint8array","task":"digest-patch"}`
				decision := tc.decision
				if attempt == 2 {
					meta = `{"algorithm":"sha384","encoding":"base64url","kind":"digest-patch","program":"VIEW|COPY|SHA384|BASE64URL","task":"verify-contract"}`
					decision = "CONTRACT_MATCH"
				}
				if req.Header.Get("Authorization") != "Bearer test-key" || json.NewDecoder(req.Body).Decode(&wire) != nil || len(wire.Messages) != 1 || wire.Messages[0].Content != meta {
					t.Error("unexpected authorization or generation payload")
				}
				fmt.Fprintf(w, `{"id":"msg_123","model":"review-1","type":"message","role":"assistant","stop_reason":%q,"content":[{"type":"text","text":%q}],"usage":{"input_tokens":100,"output_tokens":10}}`, tc.stop, decision)
			}))
			defer server.Close()
			s.ModelClient = server.Client()
			s.C.Profiles = map[string]model.Profile{"managed": {
				Name: "review-1", Adapter: "anthropic-messages", URL: server.URL, MaxCharge: 2148,
				Messages: &model.MessagesPricing{ChatPricing: model.ChatPricing{Enforced: true, MaxPrompt: 2048, MaxCompletion: 100, PromptNanos: 1, CompletionNanos: 1}},
			}}
			run := s.Run
			var validated string
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				if len(remote.published) != 0 || calls.Load() != 2 || validated != "" {
					t.Fatal("publication or validation occurred out of order")
				}
				if j.Runtime != "node" || j.Regression != "TestDigestContract" || len(j.Files) != 2 ||
					!strings.Contains(string(j.Files[source]), selected) || !strings.Contains(string(j.Files[j.TestPath]), j.Regression) {
					t.Fatal("worker did not receive the selected implementation and independent regression")
				}
				validated = repair.Digest(j.Files)
				res, err := run(ctx, root, j)
				v := worker.OperationCost{NS: 100000, CPU: 100}
				samples := []worker.OperationCost{v, v, v}
				res.DigestCosts = &worker.DigestCosts{DigestBenchmark: *j.DigestBench, Toolchain: res.Toolchain, BeforeBytes: 64, AfterBytes: 64,
					Cases: []worker.DigestCase{
						{ViewBytes: 1024, BackingBytes: 2048, Batch: 1024, Before: samples, After: samples},
						{ViewBytes: 1048576, BackingBytes: 2097152, Batch: 8, Before: samples, After: samples},
					}}

				switch tc.name {
				case "missing measurements":
					res.DigestCosts = nil
				case "missing regression":
					res.Regression = ""
				case "changed files":
					res.Files = maps.Clone(res.Files)
					res.Files[source] = []byte("unvalidated replacement")
				}
				return res, err
			}
			err := s.review(t.Context(), g, &st)
			accepted := tc.status == "program_accepted"
			expected := int32(1)
			if accepted {
				expected = 2
			}
			if calls.Load() != expected || len(st.Records) != 1 || (validated != "") != accepted {
				t.Fatalf("unexpected review outcome: %s, %v, requests %d", st.Status, err, calls.Load())
			}
			for _, rec := range st.Records {
				if rec.ModelState != tc.status || accepted && rec.Program != program || !accepted && (rec.Program != "" || rec.Validation != nil) {
					t.Fatalf("unexpected program disposition %s", rec.ModelState)
				}
			}
			if tc.name != "validated" {
				if len(remote.published) != 0 || (err != nil) != accepted {
					t.Fatalf("blocked case published %d PRs, err %v", len(remote.published), err)
				}
				return
			}
			if err != nil || len(remote.published) != 1 {
				t.Fatalf("expected a single post-validation publication: %v, %s", err, st.Status)
			}
			p := remote.published[0]
			if !p.Ready || repair.Digest(p.Files) != validated || st.Records[p.Key].Evidence != "fix-validated" || !strings.Contains(p.Body, "Compute & Storage Impact Diff") || !strings.Contains(p.Body, "1 MiB") || !strings.Contains(p.Body, "64 B before and 64 B after") {
				t.Fatal("published change did not match the validated program or its evidence")
			}
		})
	}
}
