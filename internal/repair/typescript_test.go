package repair_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func badgeRecipe(t *testing.T) repair.Recipe {
	t.Helper()
	raw, err := os.ReadFile("../../docs/examples/typescript.json")
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := repair.Load(raw)
	if err != nil || len(bundle) != 1 {
		t.Fatal("invalid TypeScript example", err)
	}
	return bundle[0]
}

func TestTypeScriptRecipe(t *testing.T) {
	const root = "../../examples/typescript"
	recipe := badgeRecipe(t)
	raw, err := os.ReadFile(filepath.Join(root, config.Path))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	report, err := inventory.Scan(t.Context(), root, inventory.Options{Include: cfg.Includes})
	algorithms := make(map[string]string)
	for _, use := range report.Uses {
		algorithms[use.Path] = use.Algorithm
	}
	if err != nil || report.Coverage.TypeScript < 3 || len(report.Uses) != 2 ||
		algorithms[recipe.Path] != "SHA-256" || algorithms["fingerprint.ts"] != "SHA-384" {
		t.Fatalf("unexpected TSX inventory %+v (%v)", report, err)
	}
	plans, err := repair.Plan(root, cfg, &report, []repair.Recipe{recipe})
	if err != nil || len(plans) != 1 {
		t.Fatal("expected one TSX repair", err, report.Gaps)
	}
	job := plans[0].Job(2, strings.Repeat("b", 40), "builder@sha256:"+strings.Repeat("a", 64), cfg)
	if job.Profile() != worker.JSProfile || job.Runtime != "both" || !job.TypeScript || job.Regression != recipe.Regression ||
		len(job.Files) != 2 || string(job.Files[recipe.Path]) != recipe.Replacement || string(job.Files[recipe.TestPath]) != recipe.Test {
		t.Fatal("TSX job lost validation requirements or reviewed changes")
	}
	for _, name := range []string{recipe.Path, recipe.TestPath} {
		cfg.Scope.Exclude = []string{name}
		if plans, err := repair.Plan(root, cfg, &inventory.Report{}, []repair.Recipe{recipe}); err != nil || len(plans) != 0 {
			t.Fatalf("recipe bypassed exclusion of %s (%v)", name, err)
		}
	}
	cfg.Scope.Exclude = nil
	recipe.SHA = strings.Repeat("0", 64)
	if plans, err := repair.Plan(root, cfg, &inventory.Report{}, []repair.Recipe{recipe}); err != nil || len(plans) != 0 {
		t.Fatal("recipe accepted with stale source hash", err)
	}
}

func TestTypeScriptRequirements(t *testing.T) {
	original := badgeRecipe(t)
	for _, tc := range []struct {
		source, test string
		coverage     int
		want         bool
	}{
		{"ts", "mjs", 0, true}, {"tsx", "ts", 0, true}, {"cts", "mts", 0, true},
		{"mts", "cts", 0, true}, {"js", "tsx", 0, true}, {"cjs", "mjs", 1, true}, {"js", "mjs", 0, false},
	} {
		t.Run(tc.source+"-"+tc.test, func(t *testing.T) {
			root := t.TempDir()
			recipe := original
			recipe.Path = "badge." + tc.source
			recipe.TestPath = "view.ciphermend." + tc.test
			data := []byte("export const original = true")
			recipe.SHA = repair.Hash(data)
			if err := os.WriteFile(filepath.Join(root, recipe.Path), data, 0600); err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal([]repair.Recipe{recipe})
			bundle, err := repair.Load(raw)
			if err != nil {
				t.Fatal(err)
			}
			var report inventory.Report
			report.Coverage.TypeScript = tc.coverage
			plans, err := repair.Plan(root, config.Defaults(), &report, bundle)
			if err != nil || len(plans) != 1 || plans[0].TypeScript != tc.want {
				t.Fatal("unexpected compiler requirement", err)
			}
		})
	}
}

func TestTypeScriptRecipePaths(t *testing.T) {
	original := badgeRecipe(t)
	for _, pair := range [][2]string{
		{"view.d.ts", original.TestPath}, {"view.d.mts", original.TestPath}, {"view.d.cts", original.TestPath},
		{"view.spec.tsx", original.TestPath}, {"view.test.ts", original.TestPath}, {"view.ciphermend.ts", original.TestPath},
		{"node_modules/example/view.ts", original.TestPath}, {"tsconfig.json", original.TestPath},
		{original.Path, "view.test.tsx"}, {original.Path, "../view.ciphermend.ts"}, {original.Path, "tests/.hidden/view.ciphermend.tsx"},
	} {
		recipe := original
		recipe.Path, recipe.TestPath = pair[0], pair[1]
		raw, _ := json.Marshal([]repair.Recipe{recipe})
		if _, err := repair.Load(raw); err == nil {
			t.Fatalf("accepted unsafe TypeScript recipe %q", pair)
		}
	}
}
