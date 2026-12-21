package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/registry"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

// A single released registry change activates only an exact operator-approved
// transition. This controller test simulates worker evidence, never execution.
func TestPublishedAdvisoryDrivesTargetedRepair(t *testing.T) {
	s, r, st := setupReview(t)
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../../examples/interop")); err != nil {
		t.Fatal(err)
	}
	before := `package interop
import "crypto/sha256"
func Fingerprint(x []byte) []byte { h:=sha256.Sum256(x); return h[:] }`
	after := strings.ReplaceAll(strings.ReplaceAll(before, "sha256", "sha512"), "Sum256", "Sum512")
	if err := os.WriteFile(filepath.Join(root, "fingerprint.go"), []byte(before), 0600); err != nil {
		t.Fatal(err)
	}
	s.Remote = func(context.Context, Grant) (Remote, error) { return &jsRemote{r, root}, nil }
	inv, err := inventory.Scan(t.Context(), root, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var occurrence string
	for _, u := range inv.Uses {
		if u.Path == "fingerprint.go" {
			occurrence = u.ID
		}
	}
	if occurrence == "" {
		t.Fatal("missing source observation")
	}
	p, write := registryFixture(t, s)
	p.Algorithms[0].Replacements = []string{"SHA-512"}
	p.Algorithms = append(p.Algorithms, registry.Algorithm{ID: "SHA-512", Classical: 2, Quantum: 2, Languages: []string{"go"}, Family: "sha2", Bytes: 64})
	a := p.Advisories[0]
	a.State = "confirmed"
	a.Effect = "replace"
	a.Priority = "now"
	p.Advisories = nil
	g := s.Grants[1]
	g.recipes = []repair.Recipe{{
		ID: "digest-transition", Scope: "integration", Mechanism: "usage-repair", SHA: repair.Hash([]byte(before)), Path: "fingerprint.go", Title: "Apply the published digest transition", Replacement: after,
		Regression: "TestFingerprint", TestPath: "fingerprint_test.go", Test: `package interop
import "testing"
func TestFingerprint(t *testing.T){if len(Fingerprint(nil))!=64 {t.Fatal("wrong length")}}`,
		Basis: "Approved fixture contract", Compatibility: "Local ephemeral identifier", Recovery: "Revert the caller",
		Policy: &repair.PolicyBinding{Occurrence: occurrence, Advisory: a.ID, Replacement: "SHA-512"},
	}}
	run := func() {
		t.Helper()
		write(p)
		if err := s.review(t.Context(), g, &st); err != nil {
			t.Fatal(err)
		}
		p.Generation++
	}
	run()
	if len(r.published) != 0 {
		t.Fatal("inactive advisory triggered a repair")
	}
	p.Advisories = []registry.Advisory{a}
	run()
	if len(r.published) != 1 || !r.published[0].Ready || !strings.Contains(r.published[0].Body, a.ID) {
		t.Fatalf("missing targeted repair, decisions %+v", st.Report.Decisions)
	}
	d := st.Report.Decisions[0]
	if !d.Verified() || d.Source != a.Source {
		t.Fatal("unverified decision")
	}
	wrong := d
	wrong.Replacement = "SHA-256"
	if wrong.Verified() || inventory.CheckTransition("fingerprint.go", []byte(before), []byte(before), d) {
		t.Fatal("accepted forged or ineffective transition")
	}
	p.Advisories[0].State = "withdrawn"
	run()
	if len(r.invalidated) != 1 || len(r.published) != 1 || len(st.Report.Decisions) != 0 {
		t.Fatal("withdrawn advisory retained approval")
	}
	p.Advisories[0].State = "reported"
	run()
	if len(r.published) != 1 {
		t.Fatal("report triggered a repair")
	}
	p.Advisories[0].State = "confirmed"
	g.recipes[0].Policy.Occurrence = "CP-AAAAAAAAAA"
	run()
	if len(r.published) != 1 {
		t.Fatal("stale occurrence triggered a repair")
	}
	g.recipes[0].Policy.Occurrence = occurrence
	p.Algorithms[1].Quantum = 0
	run()
	if len(r.published) != 1 {
		t.Fatal("downgrade triggered a repair")
	}
	p.Algorithms[1].Quantum = 2
	p.Expires = time.Now().UTC().Add(time.Hour)
	g.recipes[0].Replacement = before
	run()
	if len(r.published) != 1 {
		t.Fatal("ineffective recipe triggered a repair")
	}
}

func TestRegistryMutationDoesNotAuthorizePolicy(t *testing.T) {
	s, _, _ := setupReview(t)
	p, write := registryFixture(t, s)
	write(p)
	reg, err := s.trustedRegistry(time.Now().UTC())
	if err != nil || !reg.Verified() {
		t.Fatal(err)
	}
	reg.Advisories[0].State = "confirmed"
	if reg.Verified() {
		t.Fatal("mutated registry trusted")
	}
	var r inventory.Report
	if err := r.ApplyRegistry(reg, time.Now(), 0); err == nil || r.Registry != nil {
		t.Fatal("accepted substituted policy")
	}
}
