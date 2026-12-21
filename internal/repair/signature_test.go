package repair_test

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func TestSignatureRecipe(t *testing.T) {
	raw, err := os.ReadFile("../../docs/examples/signatures.json")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := repair.Load(raw)
	if err != nil || len(bundle) != 1 || bundle[0].Signature == nil {
		t.Fatalf("invalid sample recipe: %v", err)
	}
	for name, edit := range map[string]func(*repair.Recipe){
		"missing suite":    func(r *repair.Recipe) { r.Signature = nil },
		"unknown encoding": func(r *repair.Recipe) { r.Signature.From = "ECDSA" },
		"negative budget":  func(r *repair.Recipe) { r.Signature.MaxDualVerifyUS = -1 },
		"core":             func(r *repair.Recipe) { r.Scope = "core-library" },
		"wrong mechanism":  func(r *repair.Recipe) { r.Mechanism = "usage-repair" },
		"browser":          func(r *repair.Recipe) { r.Runtime = "both" },
		"moved test":       func(r *repair.Recipe) { r.TestPath = "sub/test.ciphermend.mjs" },
		"custom test":      func(r *repair.Recipe) { r.Test = "test" },
		"custom source":    func(r *repair.Recipe) { r.Replacement = "source" },
		"wrong regression": func(r *repair.Recipe) { r.Regression = "TestOther" },
	} {
		r, suite := bundle[0], *bundle[0].Signature
		r.Signature = &suite
		edit(&r)
		b, err := json.Marshal([]repair.Recipe{r})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := repair.Load(b); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	const root = "../../examples/signatures"
	c := config.Defaults()
	c.Validation.JavaScript = "node"
	p, err := repair.Plan(root, c, &inventory.Report{}, bundle)
	if err != nil || len(p) != 1 || p[0].Signature == nil {
		t.Fatalf("expected a dual verifier: %v", err)
	}
	src, err := os.ReadFile(root + "/" + bundle[0].Path)
	if err != nil || !bytes.HasPrefix(p[0].Files[bundle[0].Path], src) || len(p[0].Files[bundle[0].TestPath]) == 0 {
		t.Fatal("legacy source or regression missing")
	}
	if !p[0].Impact.Blocked || p[0].Impact.Rollout.Raw != 7920 || !strings.Contains(p[0].Hold(worker.Result{}), "storage") {
		t.Fatal("undersized fixture should hold promotion")
	}
	c.Validation.JavaScript = "both"
	if plans, err := repair.Plan(root, c, &inventory.Report{}, bundle); err != nil || len(plans) != 0 {
		t.Fatal("accepted a Node-only migration under a browser policy")
	}
	c.Validation.JavaScript = "node"
	bundle[0].SHA = strings.Repeat("0", 64)
	if plans, err := repair.Plan(root, c, &inventory.Report{}, bundle); err != nil || len(plans) != 0 {
		t.Fatal("accepted a stale source pin")
	}
}
