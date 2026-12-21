package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/repair"
)

const releasePlanURL = "/v1/repositories/1/release-plan"

type releasePlanResponse struct {
	SHA     string `json:"source_sha"`
	Fresh   bool
	Entries []struct {
		Key, State string
		PR         int
		Plan       struct {
			Status, Recovery, Compatibility string
			Digest                          string `json:"files_digest"`
			SHA                             string `json:"source_sha"`
			Steps                           []struct{ ID, Action, After string }
		}
		RevalidateAfter []string `json:"revalidate_after"`
	}
}

func getReleasePlan(t *testing.T, s *Service, path, token string, want int) releasePlanResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET %s returned %d, expected %d and no-store", path, w.Code, want)
	}
	for _, sensitive := range []string{repoToken, "mac.Write(message)", "export function verifyDualArtifact"} {
		if strings.Contains(w.Body.String(), sensitive) {
			t.Fatal("release plan exposed credentials or source")
		}
	}
	var got releasePlanResponse
	if want == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
	}
	return got
}

// Consume the startup queue as the scheduler does, then exercise the actual
// review and persistence paths. Reads must use the saved validation evidence.
func persistReleaseReview(t *testing.T, s *Service, g Grant) {
	t.Helper()
	var st State
	if err := s.update(g.ID, func(cur *State) error {
		cur.Pending = nil
		cur.Running = true
		cur.Current = []string{"scheduled"}
		st = *cur
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	st.NextReview = time.Now().UTC().Add(time.Hour)
	if err := s.finish(st, nil); err != nil {
		t.Fatal(err)
	}
}

func TestReleasePlanEvidence(t *testing.T) {
	s, r, _ := approvedReview(t)
	persistReleaseReview(t, s, s.Grants[1])
	got := getReleasePlan(t, s, releasePlanURL, repoToken, http.StatusOK)
	if !got.Fresh || got.SHA != r.snapshot || len(got.Entries) != 1 || len(r.published) != 2 {
		t.Fatalf("expected one current ready repair, got %+v", got)
	}
	pr, entry := r.published[1], got.Entries[0]
	plan := entry.Plan
	if !pr.Ready || entry.PR != 35 || entry.Key != pr.Key || entry.State != "ready-for-review" || plan.Status != "prepared" ||
		plan.SHA != pr.BaseSHA || plan.Digest != repair.Digest(pr.Files) || plan.Compatibility == "" || plan.Recovery == "" || len(plan.Steps) == 0 {
		t.Fatalf("release plan not bound to the reviewed repair: %+v", entry)
	}
	seen := map[string]bool{}
	previous := ""
	for _, step := range plan.Steps {
		if step.ID == "" || step.Action == "" || seen[step.ID] || step.After != previous {
			t.Fatalf("invalid release step %+v", step)
		}
		seen[step.ID] = true
		previous = step.ID
	}
	if err := s.update(1, func(cur *State) error {
		cur.Pending = []string{"push"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	stale := getReleasePlan(t, s, releasePlanURL, repoToken, http.StatusOK)
	if stale.Fresh || len(stale.Entries) != 1 || stale.Entries[0].Plan.Status != "held" {
		t.Fatalf("pending push retained preparation: %+v", stale)
	}
	if err := s.update(1, func(cur *State) error {
		cur.Pending = nil
		cur.Records[entry.Key].Validation.SourceSHA = strings.Repeat("a", 40)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mismatch := getReleasePlan(t, s, releasePlanURL, repoToken, http.StatusOK)
	if len(mismatch.Entries) != 1 || mismatch.Entries[0].Plan.Status != "held" {
		t.Fatalf("mismatched validation retained preparation: %+v", mismatch)
	}
	if len(r.published) != 2 || len(r.invalidated) != 0 {
		t.Fatal("reading a plan mutated a pull request")
	}
}

func TestReleasePlanSignatureHold(t *testing.T) {
	s, r, g, _ := signatureReview(t)
	persistReleaseReview(t, s, g)
	got := getReleasePlan(t, s, releasePlanURL, repoToken, http.StatusOK)
	if !got.Fresh || got.SHA != r.snapshot || len(got.Entries) != 1 {
		t.Fatalf("missing current signature plan: %+v", got)
	}
	entry := got.Entries[0]
	if entry.PR != 35 || entry.State != "investigation-draft" || entry.Plan.Status != "held" || entry.Plan.Recovery == "" || len(entry.Plan.Steps) == 0 {
		t.Fatalf("a passing signature test cannot clear the rollout hold: %+v", entry)
	}
	var steps []string
	for _, step := range entry.Plan.Steps {
		steps = append(steps, step.ID)
	}
	if !strings.Contains(strings.Join(steps, ","), "capacity,readers,canary,issuance,retire") {
		t.Fatalf("unsafe signature rollout order %v", steps)
	}
}

func TestReleasePlanSerializesSharedFiles(t *testing.T) {
	s, r, _ := approvedReview(t)
	persistReleaseReview(t, s, s.Grants[1])
	key := r.published[len(r.published)-1].Key
	if err := s.update(1, func(cur *State) error {
		other := cur.Records[key]
		plan := *other.Release
		plan.Scope = "integration"
		other.Release = &plan
		other.Key = key + "-next"
		other.Delivery.Number++
		other.Delivery.Head = strings.Repeat("f", 40)
		cur.Records[other.Key] = other
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got := getReleasePlan(t, s, releasePlanURL, repoToken, http.StatusOK)
	if len(got.Entries) != 2 || got.Entries[0].Key != key || got.Entries[0].Plan.Status != "prepared" ||
		got.Entries[1].Plan.Status != "held" || len(got.Entries[1].RevalidateAfter) != 1 || got.Entries[1].RevalidateAfter[0] != key {
		t.Fatalf("overlapping changes require a new review after the first change: %+v", got)
	}
}

func TestReleasePlanAccess(t *testing.T) {
	s, _, _ := approvedReview(t)
	persistReleaseReview(t, s, s.Grants[1])
	getReleasePlan(t, s, releasePlanURL, "", http.StatusForbidden)
	getReleasePlan(t, s, releasePlanURL, s.Grants[3].token, http.StatusForbidden)
	getReleasePlan(t, s, "/v1/repositories/3/release-plan", repoToken, http.StatusForbidden)
	if err := s.update(1, func(cur *State) error { cur.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	getReleasePlan(t, s, releasePlanURL, repoToken, http.StatusForbidden)
}
