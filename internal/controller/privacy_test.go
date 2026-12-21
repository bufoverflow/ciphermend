package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

const privateMarker = "UNPUBLISHED-CANARY-908"

type disclosureProbe struct {
	Remote
	public       []string
	dispatches   int
	workerPassed bool
	premature    bool
}

// A public dependency advisory must not authorize another, unpublished
// repair in the same checkout. Compare every public check and PR field with
// an otherwise identical run with no unpublished repair available.
func TestPublicAdvisoryDoesNotExposePrivateWork(t *testing.T) {
	root := npmProject(t)
	src, err := os.ReadFile("../../examples/javascript/digest.mjs")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "digest.mjs"), src, 0600); err != nil {
		t.Fatal(err)
	}
	run := func(withRecipe bool) []string {
		t.Helper()
		s, r, st := jsReview(t, root, "../../docs/examples/webcrypto.json")
		g := s.Grants[1]
		if withRecipe {
			recipe := &g.recipes[0]
			recipe.Title, recipe.Basis, recipe.Recovery, recipe.Compatibility = privateMarker, privateMarker, privateMarker, privateMarker
		} else {
			g.recipes = nil
		}
		s.Grants[1] = g
		repo, err := s.Remote(t.Context(), g)
		if err != nil {
			t.Fatal(err)
		}
		probe := &disclosureProbe{Remote: repo}
		s.Remote = func(context.Context, Grant) (Remote, error) { return &visibilityProbe{disclosureProbe: probe}, nil }
		if err := s.review(t.Context(), g, &st); err != nil {
			t.Fatal(err)
		}
		if len(r.published) != 1 || !r.published[0].Ready || r.published[0].PrivateOnly || !strings.Contains(r.published[0].Body, "GHSA-xwcq-pm8m-c4vf") {
			t.Fatal("expected only the verified package advisory to publish")
		}
		if strings.Contains(strings.Join(probe.public, " "), privateMarker) {
			t.Fatal("public output disclosed the unpublished repair")
		}
		return probe.public
	}
	if !slices.Equal(run(false), run(true)) {
		t.Fatal("public checks or metadata reveal the existence of an unpublished finding")
	}
}

func (p *disclosureProbe) DefaultBranch() string { return "main" }

func (p *disclosureProbe) Dispatch(context.Context, string, string, map[string]string) (int64, error) {
	p.dispatches++
	return 0, errors.New("unexpected Actions dispatch")
}

func (p *disclosureProbe) Check(ctx context.Context, sha, conclusion, summary string) error {
	p.public = append(p.public, sha, conclusion, summary)
	return p.Remote.Check(ctx, sha, conclusion, summary)
}

func (p *disclosureProbe) Publish(ctx context.Context, proposal forge.Proposal) (forge.Delivery, error) {
	if !proposal.PrivateOnly {
		p.public = append(p.public, proposal.Key, proposal.Title, proposal.Body, proposal.ReleaseNotes)
	}
	if !p.workerPassed {
		p.premature = true
	}
	return p.Remote.Publish(ctx, proposal)
}

// Unsupported remotes must be handled just as conservatively as failed
// visibility lookups, even when publication is enabled on the grant.
type visibilityProbe struct {
	*disclosureProbe
	private bool
	err     error
}

func (v *visibilityProbe) Private(context.Context) (bool, error) { return v.private, v.err }

func TestPrivateInvestigationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, visibility       string
		marked, allow, actions bool
	}{
		{"missing grant", "private", true, false, false},
		{"public repository", "public", true, true, false},
		{"missing visibility method", "unknown", true, true, false},
		{"failed visibility lookup", "error", true, true, false},
		{"unclassified recipe on public repository", "public", false, true, false},
		{"unclassified recipe on unknown repository", "unknown", false, true, false},
		{"unclassified recipe on failed lookup", "error", false, true, false},
		{"actions cannot receive private work", "private", true, true, true},
		{"visibility revoked during validation", "private", true, true, false},
		{"failed private validation", "private", true, true, false},
		{"authorized hosted draft", "private", true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, st := setupReview(t)
			g := s.Grants[1]
			g.AllowPrivate = tc.allow
			recipe := &g.recipes[0]
			// An ordinary integration can otherwise become ready after validation.
			recipe.Scope, recipe.Mechanism = "integration", "usage-repair"
			recipe.Private = tc.marked
			recipe.Title, recipe.Basis, recipe.Compatibility, recipe.Recovery = privateMarker, privateMarker, privateMarker, privateMarker
			if tc.actions {
				g.AllowActions = true
				s.C.BaseURL = "https://controller.example.org"
				s.C.Workflow = "example/worker/.github/workflows/worker.yml@" + strings.Repeat("a", 40)
				r.config = "version: 1\nexecution: {backend: github-actions}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\n"
			}
			s.Grants[g.ID] = g
			probe := &disclosureProbe{Remote: r}
			visible := &visibilityProbe{disclosureProbe: probe, private: tc.visibility == "private"}
			if tc.visibility == "error" {
				// Even a misleading true value accompanied by a failed lookup
				// cannot authorize publication or leak provider error details.
				visible.private, visible.err = true, errors.New(privateMarker)
			}
			s.Remote = func(context.Context, Grant) (Remote, error) {
				if tc.visibility == "unknown" {
					return probe, nil
				}
				return visible, nil
			}
			validations := 0
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				validations++
				result, err := passing(ctx, root, j)
				switch tc.name {
				case "visibility revoked during validation":
					visible.private = false
				case "failed private validation":
					result.Passed = false
				}
				probe.workerPassed = result.Passed && err == nil
				return result, err
			}
			err := s.review(t.Context(), g, &st)
			if err != nil && strings.Contains(err.Error(), privateMarker) || strings.Contains(strings.Join(probe.public, " "), privateMarker) {
				t.Fatal("private canary leaked into check, publication or error")
			}
			if probe.dispatches != 0 || probe.premature {
				t.Fatal("private data reached Actions or a branch before validation")
			}
			if st.Status == "config_invalid" || st.Status == "inventory_failed" {
				t.Fatalf("fixture failed before disclosure checks: %s", st.Status)
			}
			if tc.visibility != "private" || !tc.allow || tc.actions {
				if validations != 0 || len(r.published) != 0 {
					t.Fatal("unauthorized private work was validated or published")
				}
				return
			}
			if tc.name != "authorized hosted draft" {
				if validations != 1 || len(r.published) != 0 {
					t.Fatal("private draft was not held after revocation or failed validation")
				}
				return
			}
			if err != nil || validations != 1 || len(r.published) != 1 {
				t.Fatalf("expected one private publication after validation, got %d validations and %d publications, error %v", validations, len(r.published), err)
			}
			p := r.published[0]
			rec := st.Records[p.Key]
			if !p.PrivateOnly || p.Ready || rec.Validation == nil || !rec.Validation.Passed || rec.Delivery.State != "investigation-draft" || rec.Release != nil && rec.Release.Status == "prepared" {
				t.Fatal("private work failed to stay a validated, private-only investigation draft")
			}
		})
	}
}
