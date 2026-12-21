package repair

import (
	"slices"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/migration"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func TestReleaseSequence(t *testing.T) {
	for _, tc := range []struct {
		p    Candidate
		want []string
	}{
		{Candidate{Signature: &migration.Signature{From: "ES256", To: "SLH-DSA-SHA2-128s"}}, []string{"review", "artifact", "capacity", "readers", "canary", "issuance", "retire", "monitor"}},
		{Candidate{Goal: &Goal{}}, []string{"review", "artifact", "consumers", "recompute", "canary", "monitor"}},
		{Candidate{Finding: inventory.Finding{Mechanism: "dependency-upgrade"}}, []string{"review", "artifact", "resolve", "compatibility", "monitor"}},
		{Candidate{Finding: inventory.Finding{Scope: "core-library"}}, []string{"review", "downstream", "artifact", "compatibility", "monitor"}},
		{Candidate{Finding: inventory.Finding{Mechanism: "workaround"}}, []string{"review", "artifact", "mitigate", "monitor"}},
	} {
		plan := tc.p.Release("", nil, nil, true, "")
		if plan.Status != "held" || plan.FilesDigest != "" {
			t.Fatal("missing evidence must block")
		}
		prior := ""
		var ids []string
		for _, step := range plan.Steps {
			if step.After != prior || step.Action == "" {
				t.Fatalf("bad step %+v", step)
			}
			prior = step.ID
			ids = append(ids, step.ID)
		}
		if !slices.Equal(tc.want, ids) {
			t.Errorf("got %v, want %v", ids, tc.want)
		}
	}
}

func TestReleaseBindsValidatedFiles(t *testing.T) {
	c := Candidate{Recovery: "restore last compatible release"}
	files := map[string][]byte{"file.mjs": []byte("approved")}
	v := &worker.Result{Passed: true, Digest: Digest("job"), SourceSHA: strings.Repeat("b", 40)}
	for _, tc := range []struct {
		base         string
		ready        bool
		reason, want string
	}{
		{v.SourceSHA, true, "", "prepared"},
		{strings.Repeat("c", 40), true, "", "held"},
		{v.SourceSHA, false, "", "held"},
		{v.SourceSHA, true, "capacity limit", "held"},
	} {
		plan := c.Release(tc.base, files, v, tc.ready, tc.reason)
		if plan.Status != tc.want || plan.FilesDigest != Digest(files) || !strings.Contains(plan.Markdown(), c.Recovery) {
			t.Errorf("unexpected plan %+v", plan)
		}
	}
}
