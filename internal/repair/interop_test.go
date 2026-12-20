package repair_test

import (
	"bytes"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func TestInteropRecipe(t *testing.T) {
	root := filepath.Join("..", "..", "examples", "interop")
	read := func(path string) []byte {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	cfg, err := config.Parse(read(filepath.Join(root, config.Path)))
	if err != nil {
		t.Fatal(err)
	}
	bundle := read(filepath.Join("..", "..", "docs", "examples", "interop.json"))
	recipes, err := repair.Load(bundle)
	if err != nil || len(recipes) != 1 {
		t.Fatalf("load returned %d recipes (%v)", len(recipes), err)
	}
	r, err := inventory.Scan(t.Context(), root, inventory.Options{Include: cfg.Includes})
	if err != nil || len(r.Uses) != 1 || r.Uses[0].Provider != "crypto/hmac" || len(r.Findings) != 0 {
		t.Fatalf("unexpected baseline inventory %+v (%v)", r, err)
	}
	plans, err := repair.Plan(root, cfg, &r, recipes)
	if err != nil || len(plans) != 1 || len(r.Findings) != 1 {
		t.Fatalf("expected one matching recipe, got %d (%v)", len(plans), err)
	}
	p := plans[0]
	if p.Finding.Scope != "core-library" || p.Finding.Mechanism != "implementation-repair" || p.Finding.Substantiated {
		t.Fatalf("unexpected finding before validation %+v", p.Finding)
	}
	const image = "docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f"
	job := p.Job(101, strings.Repeat("a", 40), image, cfg)
	if job.Regression != "TestRFC4231Case1" || job.Module != "" || len(job.Files) != 2 ||
		string(job.Files["tag.go"]) != recipes[0].Replacement || string(job.Files["rfc4231_test.go"]) != recipes[0].Test {
		t.Fatal("job does not contain the reviewed replacement and regression")
	}
	for name, src := range job.Files {
		if formatted, err := format.Source(src); err != nil || !bytes.Equal(formatted, src) {
			t.Fatalf("%s is invalid or requires gofmt (%v)", name, err)
		}
	}
	t.Run("changed source", func(t *testing.T) {
		dir := t.TempDir()
		changed := append(read(filepath.Join(root, "tag.go")), []byte("// later edit\n")...)
		if err := os.WriteFile(filepath.Join(dir, "tag.go"), changed, 0600); err != nil {
			t.Fatal(err)
		}
		if plans, err := repair.Plan(dir, cfg, &inventory.Report{}, recipes); err != nil || len(plans) != 0 {
			t.Fatal("recipe matched stale input", err)
		}
	})
	t.Run("isolated validation", func(t *testing.T) {
		if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" {
			t.Skip("set CIPHERMEND_TEST_DOCKER=1 with the pinned Go image preloaded")
		}
		result, err := worker.Run(t.Context(), root, job)
		if err != nil || !p.Verified(job, result) {
			t.Fatalf("interop validation failed (%v) %s", err, result.Summary)
		}
		t.Logf("verified %s with %s", result.Regression, result.Toolchain)
	})
}
