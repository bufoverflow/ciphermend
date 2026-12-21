package repair

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
)

// Execute only the pinned internal example in a new, offline standard-library
// module. This test never loads code from a scanned repository or user input.
func TestRawTagFixtureRegression(t *testing.T) {
	b, e := os.ReadFile("../../docs/examples/rawtag-goal.json")
	if e != nil {
		t.Fatal(e)
	}
	goals, e := LoadGoals(b)
	if e != nil {
		t.Fatal(e)
	}
	const root = "../../examples/interop"
	plans, e := Generate(root, config.Defaults(), &inventory.Report{}, nil, goals)
	if e != nil || len(plans) != 1 {
		t.Fatal(e)
	}
	src, e := os.ReadFile(root + "/tag.go")
	if e != nil || Hash(src) != "ed27700d10cafc5572f4a9f7d3ac17ed6ca685e2b1d74ff4d3a5802984b8f074" {
		t.Fatal("unexpected fixture")
	}
	dir := t.TempDir()
	write := func(name string, data []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", []byte("module example.org/fixture\n\ngo 1.25.0\n"))
	write("tag_ciphermend_test.go", plans[0].Files["tag_ciphermend_test.go"])
	for i, version := range [][]byte{src, plans[0].Files["tag.go"]} {
		write("tag.go", version)
		cmd := exec.CommandContext(t.Context(), "go", "test", "-count=1", "-run", "^TestCiphermendRawTag$", ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOPROXY=off", "GOTOOLCHAIN=local", "GOFLAGS=")
		out, err := cmd.CombinedOutput()
		if i == 0 && (err == nil || !strings.Contains(string(out), "--- FAIL: TestCiphermendRawTag")) || i == 1 && err != nil {
			t.Fatalf("fixture %d: %s", i, out)
		}
	}
}
