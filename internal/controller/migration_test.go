package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type signatureRemote struct {
	*testRemote
	wideColumnOnly bool
}

func (r *signatureRemote) Snapshot(_ context.Context, root string) (string, error) {
	src := "../../examples/signatures"
	if !r.wideColumnOnly {
		if err := os.CopyFS(root, os.DirFS(src)); err != nil {
			return "", err
		}
		if r.config != "" {
			return r.snapshot, os.WriteFile(filepath.Join(root, ".github/ciphermend.yml"), []byte(r.config), 0600)
		}
		return r.snapshot, nil
	}
	if err := os.CopyFS(filepath.Join(root, ".github"), os.DirFS(src+"/.github")); err != nil {
		return "", err
	}
	for _, name := range []string{"artifact.mjs", "artifact.test.mjs"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return "", err
		}
		if err = os.WriteFile(filepath.Join(root, name), data, 0600); err != nil {
			return "", err
		}
	}
	return r.snapshot, os.WriteFile(filepath.Join(root, "schema.sql"), []byte("CREATE TABLE artifacts (signature VARBINARY(8192));"), 0600)
}

func signatureReview(t *testing.T) (*Service, *signatureRemote, Grant, State) {
	t.Helper()
	s, repo, st := setupReview(t)
	r := &signatureRemote{testRemote: repo}
	s.Remote = func(context.Context, Grant) (Remote, error) { return r, nil }
	s.C.JSImage = "local/js@sha256:" + strings.Repeat("a", 64)
	g := s.Grants[1]
	b, err := os.ReadFile("../../docs/examples/signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	g.recipes, err = repair.Load(b)
	if err != nil {
		t.Fatal(err)
	}
	s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
		result, err := passing(ctx, root, j)
		result.Profile, result.Runtime, result.Runtimes = worker.JSProfile, "node", []string{"node"}
		result.Toolchain = "node26.15.0"
		v := worker.OperationCost{NS: 2000, CPU: 2}
		samples := []worker.OperationCost{v, v, v}
		result.Signature = &worker.SignatureCosts{
			Target: j.Signature.To, Toolchain: result.Toolchain, BeforeBytes: 64, AfterBytes: 7856, BeforePublicDER: 91, AfterPublicDER: 50,
			BeforeSign: samples, BeforeVerify: samples, AfterSign: samples, AfterVerify: samples,
			DualSign: samples, DualVerify: samples,
		}
		return result, err
	}
	return s, r, g, st
}

func verifySignatureDraft(t *testing.T, s *Service, r *signatureRemote, g Grant, st State) {
	t.Helper()
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	if len(r.published) != 2 || r.published[0].Ready || r.published[1].Ready || st.Status != "needs-review" || r.checks[0] != "action_required" {
		t.Fatalf("expected two drafts and a review hold, got %d writes and %s", len(r.published), st.Status)
	}
	p := r.published[1]
	rec := st.Records[p.Key]
	if !rec.Impact.Blocked || rec.Validation == nil || !rec.Validation.Passed || rec.State != "investigation-draft" {
		t.Fatalf("expected validated draft with impact hold, got %s", rec.State)
	}
	for _, pr := range r.published {
		for _, marker := range []string{"## Compute & Storage Impact Diff", "7920", "10560", "512", "8192"} {
			if !strings.Contains(pr.Body, marker) {
				t.Errorf("missing %q from draft", marker)
			}
		}
	}
	for _, marker := range []string{"Rollout blocked", "Sign wall", "Verify CPU", "141 B", "7.920 GB"} {
		if !strings.Contains(p.Body, marker) {
			t.Errorf("missing %q after validation", marker)
		}
	}
	if !strings.Contains(p.ReleaseNotes, "Never retry v2 as v1") || !strings.Contains(string(p.Files["artifact.mjs"]), "function verifyDualArtifact") {
		t.Error("missing staged migration or release plan")
	}
}

func TestSignatureReview(t *testing.T) {
	s, r, g, st := signatureReview(t)
	verifySignatureDraft(t, s, r, g, st)
}

func TestDockerSignatureReview(t *testing.T) {
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" {
		t.Skip("requires Docker and a pinned JS image")
	}
	s, r, g, st := signatureReview(t)
	s.C.JSImage, s.Run = os.Getenv("CIPHERMEND_JS_IMAGE"), worker.Run
	verifySignatureDraft(t, s, r, g, st)
}

func TestSignatureReadinessRevoked(t *testing.T) {
	s, r, g, st := signatureReview(t)
	r.wideColumnOnly = true
	g.recipes[0].Signature.MaxDualSignUS = 2
	if err := s.review(t.Context(), g, &st); err != nil || len(r.published) != 2 || !r.published[1].Ready {
		t.Fatalf("capacity and timings within limits, got %s, %v", st.Status, err)
	}
	run := s.Run
	s.Run = func(ctx context.Context, root string, job worker.Job) (worker.Result, error) {
		res, err := run(ctx, root, job)
		for i := range res.Signature.DualSign {
			res.Signature.DualSign[i].NS++
		}
		return res, err
	}
	if err := s.review(t.Context(), g, &st); err != nil || len(r.published) != 3 || r.published[2].Ready || !strings.Contains(r.published[2].Body, "latency ceiling") {
		t.Fatalf("must withdraw readiness on slower measurement, got %s, %v", st.Status, err)
	}
}

func TestSignatureRequiresProposal(t *testing.T) {
	s, r, g, st := signatureReview(t)
	g.recipes[0].Signature.RequireModel = true
	s.Run = func(context.Context, string, worker.Job) (worker.Result, error) {
		t.Fatal("missing proposal must stop before validation")
		return worker.Result{}, nil
	}
	if err := s.review(t.Context(), g, &st); err != nil || len(r.published) > 0 || len(st.Records) != 1 {
		t.Fatalf("expected a hold before publication, got %s, %v", st.Status, err)
	}
	for _, rec := range st.Records {
		if rec.ModelState != "model_required" || rec.State != "needs-review" {
			t.Fatalf("unexpected state %s, %s", rec.ModelState, rec.State)
		}
	}
}

func TestSignatureReviewCacheScope(t *testing.T) {
	s, r, g, st := signatureReview(t)
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Report.Contexts) == 0 || len(r.published) == 0 {
		t.Fatal("missing local context or draft")
	}
	p := repair.Candidate{Signature: g.recipes[0].Signature, Finding: inventory.Finding{Path: "artifact.mjs"}, Files: r.published[0].Files}
	key := func() string { return reviewKey(g, model.Profile{Name: "model"}, &st, p, p.Signature.Metadata()) }
	start := key()
	st.SHA = "another revision"
	if key() != start {
		t.Fatal("unrelated changes invalidated the decision")
	}
	st.Report.ContextsTruncated = true
	if key() == start {
		t.Fatal("a globally truncated index must bind to the revision")
	}
	st.Report.ContextsTruncated = false
	g.Installation++
	if key() == start {
		t.Fatal("installation changed without invalidating decision")
	}
	g.Installation--
	for i := range st.Report.Contexts {
		st.Report.Contexts[i].Digest = "changed"
	}
	if key() == start {
		t.Fatal("calling context changed without invalidating decision")
	}
	st.Report.Contexts = nil
	incomplete := key()
	st.SHA = "unresolved revision"
	if key() == incomplete {
		t.Fatal("missing graph should bind decision to the revision")
	}
}

func TestProviderKeyCannotCrossInstallations(t *testing.T) {
	s, _, _ := setupReview(t)
	t.Setenv("TEST_PROVIDER", "company-owned-provider-token")
	s.C.Profiles = map[string]model.Profile{"managed": {Name: "test-v1", URL: "https://example.invalid", TokenEnv: "TEST_PROVIDER", MaxCharge: 1000}}
	for i := range s.C.Grants {
		s.C.Grants[i].Profile = "managed"
	}
	s.C.Grants[1].Installation++
	other := &Service{Secret: s.Secret, C: s.C, DB: s.DB, Remote: s.Remote}
	if err := other.Init(nil); err == nil || !strings.Contains(err.Error(), "isolated by installation") {
		t.Fatalf("shared credential accepted or wrong error: %v", err)
	}
}

func TestGatedSignatureReview(t *testing.T) {
	for _, tc := range []struct {
		name, serving, stop, decision, status string
	}{
		{"proposal", "review-1", "end_turn", model.ProposeDualVerify, "dual_verifier_proposed"},
		{"fallback", "other", "end_turn", model.ProposeDualVerify, "route_unverified"},
		{"refusal", "review-1", "refusal", model.ProposeDualVerify, "refused"},
		{"defer", "review-1", "end_turn", model.DeferMigration, "migration_deferred"},
		{"budget", "review-1", "end_turn", model.ProposeDualVerify, "deferred_budget"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, g, st := signatureReview(t)
			g.Profile, g.providerToken, g.Ceiling = "managed", "test-key", "1.00"
			g.recipes[0].Signature.RequireModel = true
			budget := g.Ceiling
			if tc.name == "budget" {
				budget = "0.00"
			}
			r.config = fmt.Sprintf("version: 1\nexecution: {backend: hosted}\nmodel: {profile: managed}\nbudget: {monthly_usd: '%s'}\nvalidation: {javascript: node}\n", budget)
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				calls.Add(1)
				var wire struct{ Messages []struct{ Content string } }
				if req.Header.Get("Authorization") != "Bearer test-key" || json.NewDecoder(req.Body).Decode(&wire) != nil || len(wire.Messages) != 1 ||
					wire.Messages[0].Content != `{"from":"ES256","stage":"dual-verify","task":"signature-migration","to":"SLH-DSA-SHA2-128s"}` {
					t.Error("wrong credential or unexpected data sent to model")
				}
				fmt.Fprintf(w, `{"id":"msg_123","model":%q,"type":"message","role":"assistant","stop_reason":%q,"content":[{"type":"text","text":%q}],"usage":{"input_tokens":100,"output_tokens":5}}`, tc.serving, tc.stop, tc.decision)
			}))
			defer server.Close()
			s.ModelClient = server.Client()
			s.C.Profiles = map[string]model.Profile{"managed": {
				Name: "review-1", Adapter: "anthropic-messages", URL: server.URL, MaxCharge: 2148,
				Messages: &model.MessagesPricing{ChatPricing: model.ChatPricing{Enforced: true, MaxPrompt: 2048, MaxCompletion: 100, PromptNanos: 1, CompletionNanos: 1}},
			}}
			for range 2 {
				if err := s.review(t.Context(), g, &st); err != nil || len(st.Records) != 1 {
					t.Fatalf("review failed %v, %s", err, st.Status)
				}
				for _, rec := range st.Records {
					if rec.ModelState != tc.status || rec.ChargePending != (tc.name == "fallback") || (rec.Validation != nil) != (tc.name == "proposal") {
						t.Fatalf("unexpected decision %s, pending %t, reason %s", rec.ModelState, rec.ChargePending, rec.Reason)
					}
				}
			}
			if (len(r.published) > 0) != (tc.name == "proposal") {
				t.Fatal("unexpected PR publication")
			}
			wantCalls, spent, held := int32(1), int64(105), int64(0)
			switch tc.name {
			case "budget":
				wantCalls, spent = 0, 0
			case "fallback":
				spent, held = 0, 2148
			}
			period, err := (model.Ledger{DB: s.DB}).Status(g.ID, 1e9, time.Now())
			if err != nil || period.Spent != spent || period.Reserved != held || calls.Load() != wantCalls {
				t.Fatalf("unexpected billing or duplicate inference, calls %d, period %+v, err %v", calls.Load(), period, err)
			}
		})
	}
}
