package controller

import (
	"os"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

func TestRawTagGoalStillRequiresCoreEvidence(t *testing.T) {
	s, r, st := setupReview(t)
	g := s.Grants[1]
	g.recipes = nil
	b, err := os.ReadFile("../../docs/examples/rawtag-goal.json")
	if err != nil {
		t.Fatal(err)
	}
	g.goals, err = repair.LoadGoals(b)
	if err != nil || len(g.goals) != 1 {
		t.Fatal(err)
	}
	g.goals[0].RequireModel = false
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	if len(r.published) != 1 {
		t.Fatalf("expected one draft, got %d", len(r.published))
	}
	p := r.published[0]
	rec := st.Records[p.Key]
	if p.Scope != "core-library" || p.Ready || rec.Core == nil || rec.Validation == nil || !rec.Validation.Passed || !strings.Contains(p.Body, "not-run") || rec.Release.Status != "held" {
		t.Fatal("generated goal bypassed core evidence")
	}
}
func TestModelFindingCap(t *testing.T) {
	s, _, g, st := generationReview(t)
	s.C.Profiles = map[string]model.Profile{g.Profile: {Name: "no-call"}}
	st.modelFindings = 10
	var rec Record
	if s.modelReview(t.Context(), g, &st, &repair.Candidate{Goal: &g.goals[0]}, &rec) || rec.ModelState != "run_limit" {
		t.Fatal(rec.ModelState)
	}
}
