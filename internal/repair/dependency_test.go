package repair_test

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

// Minimal historical package ranges for a deterministic two-advisory fixture.
// This catalog is intentionally incomplete and carries no current release recommendation.
// https://pkg.go.dev/vuln/GO-2024-3321
// https://vuln.go.dev/ID/GO-2025-3487.json
const goAdvisories = `[
  {"id":"GO-2024-3321","aliases":["CVE-2024-45337","GHSA-v778-237x-gjrc"],
   "affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/crypto"},
   "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.31.0"}]}]}]},
  {"id":"GO-2025-3487","aliases":["CVE-2025-22869"],
   "affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/crypto"},
   "ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.35.0"}]}]}]}
]`

const goManifest = `module example.org/service

go 1.25.0

require golang.org/x/crypto v0.30.0 // retain this note
`

func dependencyFixture(t *testing.T) (string, inventory.Report) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(goManifest), 0600); err != nil {
		t.Fatal(err)
	}
	r, err := inventory.Scan(t.Context(), root, inventory.Options{Catalog: []byte(goAdvisories), GoList: func(context.Context, string) ([]byte, error) {
		return []byte(`{"Main":true,"Path":"example.org/service"}
{"Path":"golang.org/x/crypto","Version":"v0.30.0"}`), nil
	}})
	if err != nil || len(r.Findings) != 2 {
		t.Fatalf("scan failed %v %+v", err, r)
	}
	return root, r
}

func TestDependencyPlanAndValidation(t *testing.T) {
	root, r := dependencyFixture(t)
	c := config.Defaults()
	plans, err := repair.Plan(root, c, &r, nil)
	if err != nil || len(plans) != 1 {
		t.Fatalf("expected one plan for two records, got %d (%v)", len(plans), err)
	}
	p := plans[0]
	if len(p.Related) != 1 {
		t.Fatalf("lost related evidence %+v", p)
	}
	sources := []string{}
	for _, f := range []inventory.Finding{p.Finding, p.Related[0]} {
		if !f.Substantiated || !f.Resolved || len(f.Sources) != 1 || f.Fixed != "v0.35.0" {
			t.Fatal(f)
		}
		sources = append(sources, f.Sources[0].ID)
	}
	slices.Sort(sources)
	if !slices.Equal(sources, []string{"GO-2024-3321", "GO-2025-3487"}) {
		t.Fatal(sources)
	}
	expected := strings.Replace(goManifest, "v0.30.0", "v0.35.0", 1)
	if len(p.Files) != 1 || string(p.Files["go.mod"]) != expected {
		t.Fatalf("unexpected change %q", p.Files)
	}

	// Exercise controller acceptance with a simulated result. No toolchain or
	// network is required to run repository code for this contract test.
	j := p.Job(101, strings.Repeat("b", 40), "builder@sha256:"+strings.Repeat("a", 64), c)
	if j.Module != "golang.org/x/crypto" || j.Version != "v0.35.0" {
		t.Fatal(j)
	}
	sample := worker.Sample{LatencyNS: 100, CPUMicrosec: 50, PeakBytes: 1024, ArtifactBytes: 256}
	measures := []worker.Sample{sample, sample, sample}
	result := worker.Result{JobID: j.ID, Digest: j.Digest, SourceSHA: j.SourceSHA, Passed: true, Profile: worker.Profile,
		Toolchain: "go1.25.0", Files: p.Files, Baseline: measures, Candidate: measures}
	if p.Verified(j, result) {
		t.Fatal("accepted an unresolved candidate")
	}
	result.Resolved = true
	if !p.Verified(j, result) {
		t.Fatal("rejected matching graph and validation evidence")
	}
	result.SourceSHA = strings.Repeat("c", 40)
	if p.Verified(j, result) {
		t.Fatal("replayed evidence on a different commit")
	}

	// Scan the proposed manifest against the same catalog without touching the source.
	next := t.TempDir()
	if err := os.WriteFile(filepath.Join(next, "go.mod"), p.Files["go.mod"], 0600); err != nil {
		t.Fatal(err)
	}
	updated, err := inventory.Scan(t.Context(), next, inventory.Options{Catalog: []byte(goAdvisories)})
	if err != nil || len(updated.Findings) != 0 || len(updated.Dependencies) != 1 {
		t.Fatal(updated, err)
	}
}

func TestDependencyPlanScopeAndStaleness(t *testing.T) {
	root, r := dependencyFixture(t)
	for _, path := range []string{"go.mod", "go.sum"} {
		c := config.Defaults()
		c.Scope.Exclude = []string{path}
		if plans, err := repair.Plan(root, c, &r, nil); err != nil || len(plans) != 0 {
			t.Fatalf("scope exclusion %q ignored, got %+v (%v)", path, plans, err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte(goManifest+"// human edit\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if plans, err := repair.Plan(root, config.Defaults(), &r, nil); err != nil || len(plans) != 0 {
		t.Fatalf("stale evidence yielded %+v (%v)", plans, err)
	}
}
