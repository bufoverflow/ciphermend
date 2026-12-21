package repair_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/migration"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

func advisoryCandidate() repair.Candidate {
	const id = "GO-2025-3487"
	return repair.Candidate{Finding: inventory.Finding{
		Path: "go.mod", Scope: "integration", Mechanism: "dependency-upgrade",
		Package: "golang.org/x/crypto", Current: "v0.34.0", Fixed: "v0.35.0",
		Advisory: id, Substantiated: true, Sources: []inventory.Source{{ID: id}},
	}}
}

func TestGuidanceRequiresAdvisoryEvidence(t *testing.T) {
	p := advisoryCandidate()
	g := repair.Recommend(p, inventory.Report{}, "", "")
	const source = "https://osv.dev/vulnerability/GO-2025-3487"
	if g.Action == "" || g.Basis == "" || len(g.Sources) != 1 || g.Sources[0] != source ||
		!strings.Contains(g.Markdown(), source) || !strings.Contains(g.Markdown(), p.Finding.Fixed) {
		t.Fatalf("missing pinned update or published evidence: %+v", g)
	}
	for _, tc := range []string{"unsubstantiated", "no sources"} {
		t.Run(tc, func(t *testing.T) {
			unverified := p
			if tc == "unsubstantiated" {
				unverified.Finding.Substantiated = false
			} else {
				unverified.Finding.Sources = nil
			}
			got := repair.Recommend(unverified, inventory.Report{}, "reviewed", "CHECK_ROLLBACK")
			if strings.Contains(got.Markdown(), p.Finding.Fixed) {
				t.Fatal("recommended a specific update without independent evidence")
			}
		})
	}
}

func TestGuidanceRejectsUntrustedText(t *testing.T) {
	p := advisoryCandidate()
	p.Finding.Sources = append(p.Finding.Sources, inventory.Source{ID: "GO-1](https://invalid.example/link)\n@team"})
	base := repair.Recommend(p, inventory.Report{}, "", "")
	if len(base.Sources) != 1 || strings.Contains(base.Markdown(), "invalid.example") || strings.Contains(base.Markdown(), "@team") {
		t.Fatalf("malformed source rendered: %+v", base)
	}
	for _, tc := range []struct{ state, note string }{
		{"reviewed", "[approve](https://invalid.example/link)\n@team"},
		{"reviewed", "CHECK_ROLLBACK\n@team"},
		{"reviewed", "test_interoperability"},
		{"refused", "TEST_INTEROPERABILITY"},
		{"route_unverified", "CHECK_ROLLBACK"},
	} {
		g := repair.Recommend(p, inventory.Report{}, tc.state, tc.note)
		if g.Action != base.Action || g.Basis != base.Basis || g.Focus != base.Focus ||
			strings.Contains(g.Markdown(), tc.note) || strings.Contains(g.Markdown(), "@team") || strings.Contains(g.Markdown(), "invalid.example") {
			t.Errorf("untrusted %s response altered recommendation or entered Markdown: %+v", tc.state, g)
		}
	}
	var previous string
	for _, note := range []string{"TEST_INTEROPERABILITY", "CHECK_ROLLBACK"} {
		g := repair.Recommend(p, inventory.Report{}, "reviewed", note)
		if g.Action != base.Action || g.Basis != base.Basis || g.Focus == "" || g.Focus == previous || g.ModelRole == "" || !strings.Contains(g.Markdown(), g.Focus) {
			t.Errorf("expected a bounded review focus for %s: %+v", note, g)
		}
		previous = g.Focus
	}
}

func TestGuidanceSignatureScope(t *testing.T) {
	p := repair.Candidate{
		Finding:   inventory.Finding{Path: "artifact.mjs", Mechanism: "signature-migration", Scope: "integration"},
		Signature: &migration.Signature{From: "ES256", To: "SLH-DSA-SHA2-128s"},
	}
	r := inventory.Report{
		Uses: []inventory.Use{{Path: "unrelated.mjs"}, {Path: "artifact.mjs", Line: 3}, {Path: "artifact.mjs", Line: 4}},
		Contexts: []inventory.ContextChunk{
			{Root: "other", Uses: []int{0}, Edges: []inventory.ContextEdge{{Caller: "irrelevant", Callee: "other"}}},
			{Root: "reader", Uses: []int{1}, Edges: []inventory.ContextEdge{{Caller: "first", Callee: "reader"}, {Caller: "second", Callee: "reader"}}},
			{Root: "writer", Uses: []int{2}, Edges: []inventory.ContextEdge{{Caller: "first", Callee: "writer"}}},
		},
	}
	g := repair.Recommend(p, r, "dual_verifier_proposed", "")
	if g.Sites != 2 || g.Callers != 2 || g.Incomplete {
		t.Fatalf("expected only the signature file's two call sites and two callers: %+v", g)
	}
	const standard = "https://csrc.nist.gov/pubs/fips/205/final"
	if !slices.Contains(g.Sources, standard) || !strings.Contains(g.Markdown(), standard) {
		t.Fatalf("missing FIPS 205 source: %+v", g)
	}
	r.Coverage.Failed = 1
	if !repair.Recommend(p, r, "", "").Incomplete {
		t.Error("failed coverage must flag incomplete guidance")
	}
	r.Coverage.Failed = 0
	r.Contexts = r.Contexts[:2]
	if !repair.Recommend(p, r, "", "").Incomplete {
		t.Error("an uncovered site must flag incomplete caller coverage")
	}
}
