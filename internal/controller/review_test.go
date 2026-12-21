package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/worker"
	bolt "go.etcd.io/bbolt"
)

const repoToken = "repository-one-private-token"

type testRemote struct {
	Remote
	published   []forge.Proposal
	invalidated []int
	checks      []string
	head        string
	config      string
	snapshot    string
	adopted     bool
}

func (r *testRemote) Snapshot(_ context.Context, root string) (string, error) {
	if err := os.CopyFS(root, os.DirFS("../../examples/interop")); err != nil {
		return "", err
	}
	if r.config != "" {
		if err := os.WriteFile(filepath.Join(root, config.Path), []byte(r.config), 0600); err != nil {
			return "", err
		}
	}
	return r.snapshot, nil
}
func (r *testRemote) Private(context.Context) (bool, error) { return true, nil }
func (r *testRemote) Head(context.Context) (string, error)  { return r.head, nil }
func (r *testRemote) Check(_ context.Context, _ string, conclusion, _ string) error {
	r.checks = append(r.checks, conclusion)
	return nil
}
func (r *testRemote) Publish(_ context.Context, p forge.Proposal) (forge.Delivery, error) {
	r.published = append(r.published, p)
	state := "investigation-draft"
	if p.Ready {
		state = "ready-for-review"
	}
	return forge.Delivery{Number: 35, Head: strings.Repeat("e", 40), State: state}, nil
}
func (r *testRemote) Invalidate(_ context.Context, n int, head string) error {
	r.invalidated = append(r.invalidated, n)
	if r.adopted {
		return forge.ErrStale
	}
	return nil
}
func passing(_ context.Context, _ string, j worker.Job) (worker.Result, error) {
	sample := worker.Sample{LatencyNS: 100000, CPUMicrosec: 22, PeakBytes: 567, ArtifactBytes: 998}
	times := []worker.Sample{sample, sample, sample}
	v := worker.OperationCost{NS: 1000000, CPU: 900}
	ops := []worker.OperationCost{v, v, v}
	allocs := []uint64{7000, 7000, 7000}
	costs := &worker.TagCosts{Toolchain: "go1.25.14", Batch: 1024, BeforeBytes: 64, AfterBytes: 32, Before: ops, After: ops, BeforeAllocs: allocs, AfterAllocs: allocs}
	if !j.TagBench {
		costs = nil
	}
	return worker.Result{TagCosts: costs, JobID: j.ID, SourceSHA: j.SourceSHA, Digest: j.Digest, Profile: worker.Profile, Toolchain: "go1.25.14", Files: j.Files, Regression: j.Regression, Passed: true, Baseline: times, Candidate: times, Resolved: j.Module != ""}, nil
}
func setupReview(t *testing.T) (*Service, *testRemote, State) {
	t.Helper()
	t.Setenv("CIPHERMEND_TEST_ONE", repoToken)
	t.Setenv("CIPHERMEND_TEST_TWO", "repository-two-private-token")
	db, err := bolt.Open(filepath.Join(t.TempDir(), "test.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r := &testRemote{snapshot: strings.Repeat("b", 40)}
	r.head = r.snapshot
	g := Grant{ID: 1, Installation: 2, Name: "example/interop", Profile: "offline", Ceiling: "0.00", AllowHosted: true, TokenEnv: "CIPHERMEND_TEST_ONE", Publish: true, Recipes: "../../docs/examples/interop.json"}
	other := g
	other.ID = 3
	other.Name = "example/other"
	other.TokenEnv = "CIPHERMEND_TEST_TWO"
	s := &Service{DB: db, C: Settings{Grants: []Grant{g, other}, Image: "go@sha256:" + strings.Repeat("e", 64)}, Secret: []byte("testing-webhook-secret-at-least-24"), Run: passing, Remote: func(context.Context, Grant) (Remote, error) { return r, nil }}
	if err := s.Init(nil); err != nil {
		t.Fatal(err)
	}
	st, err := s.load(1)
	if err != nil {
		t.Fatal(err)
	}
	st.Current = []string{"scheduled"}
	return s, r, st
}
func TestApprovalAndRevalidation(t *testing.T) {
	s, r, st := approvedReview(t)
	g := s.Grants[1]
	if e := s.review(t.Context(), g, &st); e != nil {
		t.Fatal(e)
	}
	if len(r.published) != 2 || r.published[0].Ready || !r.published[1].Ready {
		t.Fatalf("want draft then promotion, got %d writes", len(r.published))
	}
	p := r.published[1]
	for _, pr := range r.published {
		if strings.Count(pr.Body, "## Compute & Storage Impact Diff") != 1 {
			t.Fatal("missing impact section on ordinary repair")
		}
	}
	if p.ExpectedHead == "" || p.Scope != "core-library" || !strings.Contains(p.Body, "Build measurements") || !strings.Contains(p.ReleaseNotes, "Recovery") || st.Records[p.Key].Validation.Files != nil {
		t.Fatal("incorrect evidence, prior head, or release preparation")
	}
	if e := s.finish(st, nil); e != nil {
		t.Fatal(e)
	}
	persisted, err := s.load(1)
	if err != nil || persisted.LastCompletedDeep.IsZero() || persisted.NextReview.IsZero() || persisted.Records[p.Key].State != "ready-for-review" {
		t.Fatal("review was not persisted")
	}
	r.head = strings.Repeat("a", 40)
	r.snapshot = r.head
	r.adopted = true
	if e := s.review(t.Context(), g, &persisted); e != nil {
		t.Fatal(e)
	}
	if len(r.invalidated) != 1 || len(r.published) != 2 || persisted.Records[p.Key].State != "human-adopted" {
		t.Fatal("bot attempted to write over an adopted PR")
	}
}
func TestPublicationGates(t *testing.T) {
	for _, problem := range []string{"stale", "measurements", "unapproved budget", "private", "read only", "ignored", "revoked"} {
		t.Run(problem, func(t *testing.T) {
			s, r, st := setupReview(t)
			g := s.Grants[1]
			switch problem {
			case "stale", "measurements", "revoked":
				s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
					result, e := passing(ctx, root, j)
					switch problem {
					case "stale":
						r.head = strings.Repeat("9", 40)
					case "revoked":
						e = s.update(1, func(st *State) error { st.Fence++; return nil })
					case "measurements":
						result.Candidate = nil
					}
					return result, e
				}
			case "unapproved budget":
				r.config = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: offline}\nbudget: {monthly_usd: '5.00'}\n"
			case "private":
				g.recipes[0].Private = true
			case "read only":
				g.Publish = false
			case "ignored":
				st.Suppressions = map[string]config.Ignore{"recipe-" + g.recipes[0].ID: {Reason: "ignored"}}
			}
			err := s.review(t.Context(), g, &st)
			switch problem {
			case "stale", "measurements", "revoked":
				if err == nil || len(r.published) != 1 || r.published[0].Ready {
					t.Fatal("stale or incomplete candidate cleared validation")
				}
			default:
				if len(r.published) != 0 {
					t.Fatal("unauthorized publication")
				}
				if problem == "unapproved budget" && (err == nil || st.Status != "config_invalid") {
					t.Fatal("invalid configuration accepted")
				}
				if problem == "read only" && len(r.checks) > 0 {
					t.Fatal("unexpected check")
				}
			}
		})
	}
}
func TestHTTPAuthorizationAndEvents(t *testing.T) {
	s, _, st := setupReview(t)
	if err := s.review(t.Context(), s.Grants[1], &st); err != nil {
		t.Fatal(err)
	}
	if err := s.finish(st, nil); err != nil {
		t.Fatal(err)
	}
	handler := s.Handler()
	call := func(method, path, token, body, event, key string) int {
		t.Helper()
		req := httptest.NewRequest(method, "/v1/"+path, strings.NewReader(body))
		if event != "" {
			m := hmac.New(sha256.New, []byte(token))
			m.Write([]byte(body))
			req.Header.Set("X-Hub-Signature-256", fmt.Sprintf("sha256=%x", m.Sum(nil)))
			req.Header.Set("X-GitHub-Delivery", key)
			req.Header.Set("X-GitHub-Event", event)
		} else {
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Idempotency-Key", key)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if strings.Contains(rec.Body.String(), repoToken) {
			t.Fatal("leaked credentials")
		}
		return rec.Code
	}
	for _, path := range []string{"status", "inventory", "inventory?format=cbom", "budget", "findings"} {
		if call("GET", "repositories/1/"+path, repoToken, "", "", "") != 200 || call("GET", "repositories/3/"+path, repoToken, "", "", "") != 403 {
			t.Fatal(path)
		}
	}
	for range 2 {
		if call("POST", "repositories/1/reviews", repoToken, "", "", "req-1") != 202 {
			t.Fatal("manual review")
		}
	}
	finding := "findings/" + st.Report.Findings[0].ID
	if call("GET", finding, repoToken, "", "", "") != 200 || call("POST", finding+"/suppressions", repoToken, `{"reason":"temporary policy"}`, "", "") != 201 || s.live(&st) {
		t.Fatal("suppression failed to revoke lease")
	}
	const push = `{"ref":"refs/heads/main","repository":{"id":1,"default_branch":"main"},"installation":{"id":2}}`
	hook := func(event, key, body string) int {
		return call(http.MethodPost, "github/webhooks", string(s.Secret), body, event, key)
	}
	if call("POST", "github/webhooks", "bad", push, "push", "test") != 401 || hook("push", "test", push) != 202 || hook("push", "test", push) != 202 || hook("push", "test", push+" ") != 409 {
		t.Fatal("delivery signature, replay or conflict")
	}
	if hook("pull_request", "fork", `{"installation":{"id":2},"repository":{"id":1},"action":"closed","pull_request":{"number":35,"head":{"ref":"ciphermend/a","repo":{"id":456}}}}`) != 202 {
		t.Fatal("fork")
	}
	cur, err := s.load(1)
	if err != nil || strings.Join(cur.Pending, ",") != "startup,manual,policy,push" {
		t.Fatal(cur.Pending, err)
	}
	if hook("installation_repositories", "uninstall", `{"installation":{"id":2},"repositories_removed":[{"id":1}]}`) != 202 || call("GET", "repositories/1/inventory", repoToken, "", "", "") != 403 {
		t.Fatal("stale access")
	}
	cur, err = s.load(1)
	if err != nil || len(cur.Report.Uses) > 0 || len(cur.Records) > 0 || !cur.Disabled {
		t.Fatal("removed repository retained data")
	}
}
func TestScheduleLoop(t *testing.T) {
	s, _, _ := setupReview(t)
	delete(s.Grants, 3)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { s.Start(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("scheduler did not finish")
		case <-time.After(5 * time.Millisecond):
			st, err := s.load(1)
			if err != nil {
				t.Fatal(err)
			}
			if st.Status == "needs-review" && !st.Running {
				return
			}
		}
	}
}
