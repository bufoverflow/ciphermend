package repair_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

const aliasTag = `package tags

import auth "crypto/hmac"
import digest "crypto/sha256"
import repr "encoding/hex"

// AuthTag returns exactly the raw bytes.
func AuthTag(k []byte, data []byte) []byte {
	h := auth.New(digest.New, k)
	h.Write(data) // all bytes
	return []byte(repr.EncodeToString(h.Sum(/* empty prefix */nil))) // raw
}
`

func TestGeneratedGoTag(t *testing.T) {
	b, err := os.ReadFile("../../docs/examples/rawtag-goal.json")
	if err != nil {
		t.Fatal(err)
	}
	goals, err := repair.LoadGoals(b)
	if err != nil || len(goals) != 1 {
		t.Fatal("invalid example goal", err)
	}
	root := "../../examples/interop"
	c := config.Defaults()
	r, err := inventory.Scan(t.Context(), root, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	plans, err := repair.Generate(root, c, &r, nil, goals)
	if err != nil || len(plans) != 1 || len(r.Findings) != 1 {
		t.Fatal("expected a generated raw-tag candidate", err)
	}
	p := plans[0]
	if p.Finding.Scope != "core-library" || p.Finding.Mechanism != "generated-repair" || p.Finding.Substantiated ||
		p.Goal == nil || *p.Goal != goals[0] || p.Compatibility == "" || p.Recovery == "" || p.Finding.Evidence == "" {
		t.Fatal("invalid core classification or insufficient evidence")
	}
	src, err := os.ReadFile(root + "/tag.go")
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer("\t\"encoding/hex\"\n", "", "[]byte(hex.EncodeToString(mac.Sum(nil)))", "mac.Sum(nil)").Replace(string(src))
	if len(p.Files) != 2 || string(p.Files["tag.go"]) != want {
		t.Fatal("changed unrelated source")
	}
	test := p.Files["tag_ciphermend_test.go"]
	for _, v := range []struct {
		key     []byte
		message string
	}{
		{bytes.Repeat([]byte{11}, 20), "Hi There"}, {[]byte("Jefe"), "what do ya want for nothing?"},
	} {
		h := hmac.New(sha256.New, v.key)
		h.Write([]byte(v.message))
		if !bytes.Contains(test, []byte(hex.EncodeToString(h.Sum(nil)))) || !bytes.Contains(test, []byte(v.message)) {
			t.Fatal("incorrect known-answer vector")
		}
	}
	for name, data := range p.Files {
		formatted, err := format.Source(data)
		if err != nil || !bytes.Equal(formatted, data) {
			t.Fatal("invalid generated Go source", name, err)
		}
	}
	chosen, err := p.WithProgram("RAW|HMAC-SHA256")
	if err != nil || repair.Digest(p.Files) != repair.Digest(chosen.Files) {
		t.Fatal("typed selection changed the patch", err)
	}
	for _, bad := range []string{"", "RAW|HMAC-SHA384", "RAW|HMAC-SHA256\nextra", "VIEW|SHA256|HEX"} {
		if _, err := p.WithProgram(bad); err == nil {
			t.Fatal("unapproved program accepted")
		}
	}
	const image = "docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f"
	j := p.Job(3, strings.Repeat("a", 40), image, c)
	if j.Profile() != worker.Profile || j.Regression != "TestCiphermendRawTag" || j.TestPath != "" || j.DigestBench != nil || j.Signature != nil {
		t.Fatal("wrong Go worker profile")
	}
	s := worker.Sample{LatencyNS: 10000, CPUMicrosec: 10, PeakBytes: 512, ArtifactBytes: 900}
	samples := []worker.Sample{s, s, s}
	result := worker.Result{JobID: j.ID, Digest: j.Digest, SourceSHA: j.SourceSHA, Profile: j.Profile(), Regression: j.Regression,
		Files: j.Files, Passed: true, Toolchain: "go1.25.14", Baseline: samples, Candidate: samples}
	if !j.TagBench || p.Verified(j, result) {
		t.Fatal("missing operation evidence accepted")
	}
	v := worker.OperationCost{NS: 1000000, CPU: 900}
	ops := []worker.OperationCost{v, v, v}
	allocs := []uint64{7000, 7000, 7000}
	costs := &worker.TagCosts{Toolchain: "go1.25.14", Batch: 1024, BeforeBytes: 64, AfterBytes: 32, Before: ops, After: ops, BeforeAllocs: allocs, AfterAllocs: allocs}
	result.TagCosts = costs
	if !p.Verified(j, result) {
		t.Fatal("functional results must satisfy the Go contract")
	}
	result.Regression = "TestOther"
	if p.Verified(j, result) {
		t.Fatal("unrelated regression accepted")
	}
	t.Run("isolated worker", func(t *testing.T) {
		if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" {
			t.Skip("requires the pinned offline Go image")
		}
		actual, err := worker.Run(t.Context(), root, j)
		if err != nil || !p.Verified(j, actual) {
			t.Fatal("isolated regression failed", err)
		}
	})
}

func aliasGoal(t *testing.T, src string) (string, repair.Goal) {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "tags"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "tags/tag.go"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	return root, repair.Goal{Kind: "go-raw-tag", Path: "tags/tag.go", Export: "AuthTag", SHA: repair.Hash([]byte(src)), Algorithm: "hmac-sha256", Encoding: "raw", RequireModel: true}
}

func TestGeneratedGoTagLayouts(t *testing.T) {
	root, g := aliasGoal(t, aliasTag)
	c := config.Defaults()
	r := inventory.Report{}
	plans, err := repair.Generate(root, c, &r, nil, []repair.Goal{g, g})
	if err != nil || len(plans) != 1 || !plans[0].Goal.RequireModel {
		t.Fatal("expected exactly one alias repair", err)
	}
	want := strings.NewReplacer("import repr \"encoding/hex\"\n", "", "[]byte(repr.EncodeToString(h.Sum(/* empty prefix */nil)))", "h.Sum(/* empty prefix */nil)").Replace(aliasTag)
	if string(plans[0].Files[g.Path]) != want {
		t.Fatal("unrelated edits or lost comments")
	}
	const testPath = "tags/tag_ciphermend_test.go"
	if !bytes.Contains(plans[0].Files[testPath], []byte("AuthTag(v.key,")) {
		t.Fatal("wrong test subject")
	}
	for _, data := range plans[0].Files {
		if _, err := parser.ParseFile(token.NewFileSet(), "", data, 0); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(filepath.Join(root, g.Path)); err != nil || string(b) != aliasTag {
		t.Fatal("source changed during planning")
	}
	if _, err := os.Stat(filepath.Join(root, testPath)); !os.IsNotExist(err) {
		t.Fatal("test written into source tree")
	}
	reject := func() {
		t.Helper()
		if plans, err := repair.Generate(root, c, &r, nil, []repair.Goal{g}); err != nil || len(plans) != 0 {
			t.Fatal("generated out-of-contract repair", err)
		}
	}
	c.Scope.Exclude = []string{"**/*_test.go"}
	reject()
	c.Scope.Exclude = nil
	original := g.SHA
	g.SHA = strings.Repeat("0", 64)
	reject()
	g.SHA = original
	r.Decisions = []inventory.Decision{{State: "confirmed", Path: g.Path}}
	reject()
	r.Decisions = nil
	if err := os.WriteFile(filepath.Join(root, testPath), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	reject()
}

func TestGeneratedGoTagRejectsUnsupportedSources(t *testing.T) {
	for _, change := range [][2]string{
		{"crypto/hmac", "example.invalid/hmac"}, {"digest.New", "digest.New224"}, {"digest.New, k", "digest.New, data"},
		{"h.Write(data)", "h.Write(k)"}, {"h.Write(data)", "h.Write(data); logData()"}, {"h.Write(data)", "if h != nil { h.Write(data) }"},
		{"h.Sum(", "other.Sum("}, {"nil)))", "data)))"}, {"[]byte(repr.", "[]byte(/* keep */repr."}, {"EncodeToString", "Other"},
		{"func AuthTag", "func (r receiver) AuthTag"}, {"AuthTag(k", "AuthTag(repr"}, {"data []byte", "data string"},
		{"package tags", "//go:build linux\npackage tags"}, {"package tags", "//line spoof.go:444\npackage tags"},
		{"func AuthTag", "var nil []byte\nfunc AuthTag"}, {"h :=", "auth :="}, {"import digest", "import ."},
		{"// raw", "// raw\n}\nfunc arbitrary() {"}, {"package tags", "package ?"}, {"// raw", "// raw" + strings.Repeat(" ", 16384)},
	} {
		src := strings.Replace(aliasTag, change[0], change[1], 1)
		if src == aliasTag {
			t.Fatal("bad fixture", change)
		}
		root, g := aliasGoal(t, src)
		plans, err := repair.Generate(root, config.Defaults(), &inventory.Report{}, nil, []repair.Goal{g})
		if err != nil || len(plans) != 0 {
			t.Errorf("unsupported source accepted %q: %v", change, err)
		}
	}
}

func TestGeneratedGoTagRejectsSymlink(t *testing.T) {
	root, g := aliasGoal(t, aliasTag)
	if err := os.Symlink("tags", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	g.Path = "link/tag.go"
	if plans, err := repair.Generate(root, config.Defaults(), &inventory.Report{}, nil, []repair.Goal{g}); err != nil || len(plans) != 0 {
		t.Fatal("followed a symlink", err)
	}
}

func TestGeneratedTagOperationCeiling(t *testing.T) {
	c := config.Defaults()
	c.Validation.Limits.OperationCPU = 1
	c.Validation.Limits.OperationLatency = 1
	b, err := os.ReadFile("../../docs/examples/rawtag-goal.json")
	if err != nil {
		t.Fatal(err)
	}
	goals, err := repair.LoadGoals(b)
	if err != nil {
		t.Fatal(err)
	}
	items, err := repair.Generate("../../examples/interop", c, &inventory.Report{}, nil, goals)
	if err != nil || len(items) != 1 {
		t.Fatal(err)
	}
	p := items[0]
	sample := worker.OperationCost{NS: 1024000, CPU: 1024}
	samples := []worker.OperationCost{sample, sample, sample}
	allocs := []uint64{7000, 7000, 7000}
	costs := &worker.TagCosts{Toolchain: "go1.25.14", Batch: 1024, BeforeBytes: 64, AfterBytes: 32, Before: samples, After: samples, BeforeAllocs: allocs, AfterAllocs: allocs}
	r := worker.Result{Passed: true, Toolchain: costs.Toolchain, TagCosts: costs}
	if reason := p.Hold(r); reason != "" {
		t.Fatal("inclusive limit rejected", reason)
	}
	costs.After[0].CPU++
	costs.After[1].CPU++
	if reason := p.Hold(r); reason == "" {
		t.Fatal("over-budget median accepted")
	}
	if !strings.Contains(p.ImpactMarkdown(&r), "1 µs") {
		t.Fatal("limits missing from impact report")
	}
}
