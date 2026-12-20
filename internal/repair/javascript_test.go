package repair_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func TestWebCryptoRecipe(t *testing.T) {
	root := "../../examples/javascript"
	raw, err := os.ReadFile("../../docs/examples/webcrypto.json")
	if err != nil {
		t.Fatal(err)
	}
	recipes, err := repair.Load(raw)
	if err != nil || len(recipes) != 1 {
		t.Fatal("bundle", err)
	}
	original := recipes[0]
	for _, tc := range []struct{ repo, required, want string }{
		{"node", "node", "node"}, {"browser", "browser", "browser"}, {"both", "node", "both"},
		{"node", "both", "both"}, {"browser", "node", "both"}, {"node", "browser", "both"},
	} {
		c := config.Defaults()
		c.Validation.JavaScript = tc.repo
		recipe := original
		recipe.Runtime = tc.required
		recipe.Scope = "core-library"
		recipe.Mechanism = "implementation-repair"
		data, _ := json.Marshal([]repair.Recipe{recipe})
		bundle, err := repair.Load(data)
		if err != nil {
			t.Fatal(err)
		}
		report, err := inventory.Scan(t.Context(), root, inventory.Options{})
		if err != nil {
			t.Fatal(err)
		}
		plans, err := repair.Plan(root, c, &report, bundle)
		if err != nil || len(plans) != 1 {
			t.Fatal(err, report.Gaps)
		}
		j := plans[0].Job(2, strings.Repeat("b", 40), "builder@sha256:"+strings.Repeat("a", 64), c)
		if j.Profile() != worker.JSProfile || j.Runtime != tc.want || j.TestPath != recipe.TestPath || len(j.Files) != 2 || plans[0].Finding.Scope != "core-library" {
			t.Fatal("lost required environment or scope", tc)
		}
	}
	for _, edit := range []func(*repair.Recipe){
		func(r *repair.Recipe) { r.Runtime = "" },
		func(r *repair.Recipe) { r.Runtime = "arbitrary" },
		func(r *repair.Recipe) { r.Path = "package.json" },
		func(r *repair.Recipe) { r.Path = "node_modules/a/index.js" },
		func(r *repair.Recipe) { r.Path = "library.test.js" },
		func(r *repair.Recipe) { r.TestPath = "foo_test.go" },
		func(r *repair.Recipe) { r.TestPath = "../outside.ciphermend.mjs" },
		func(r *repair.Recipe) { r.TestPath = ".github/x.ciphermend.mjs" },
		func(r *repair.Recipe) { r.Regression = "not a test" },
	} {
		recipe := original
		edit(&recipe)
		data, _ := json.Marshal([]repair.Recipe{recipe})
		if _, err := repair.Load(data); err == nil {
			t.Fatal("unsafe JavaScript recipe accepted")
		}
	}
	c := config.Defaults()
	c.Scope.Exclude = []string{"tests/**"}
	if plans, err := repair.Plan(root, c, &inventory.Report{}, recipes); err != nil || len(plans) != 0 {
		t.Fatal("excluded tests bypassed scope policy")
	}
}
