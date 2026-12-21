package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func rawTagFixture() (snapshot, Job, TagCosts) {
	base, j := fixture()
	j.TagBench, j.Regression = true, "TestCiphermendRawTag"
	j.Files["size_test.go"] = bytes.ReplaceAll(j.Files["size_test.go"], []byte("TestSize"), []byte(j.Regression))
	return base, j, TagCosts{
		Toolchain: "go1.25.14", Batch: 1024, BeforeBytes: 64, AfterBytes: 32,
		Before:       []OperationCost{{NS: 2048000, CPU: 1024}, {NS: 4096000, CPU: 2048}, {NS: 1024000, CPU: 512}},
		After:        []OperationCost{{NS: 1024000, CPU: 512}, {NS: 2048000, CPU: 256}, {NS: 512000, CPU: 1024}},
		BeforeAllocs: []uint64{8192, 8192, 9216}, AfterAllocs: []uint64{6144, 6144, 7168},
	}
}

func TestRawTagBenchmarkIsolation(t *testing.T) {
	base, j, m := rawTagFixture()
	trusted, err := (snapshot{"tagcost.go": tagBenchmark}).encode()
	if err != nil {
		t.Fatal(err)
	}
	base["tagcost.go"] = []byte("MUST NOT RUN")
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	tests, builds, benchmarks := 0, 0, 0
	run := func(ctx context.Context, image string, src []byte, script string, args ...string) ([]byte, int, error) {
		switch script {
		case testScript:
			tests++
			if tests == 1 {
				return events("fail", j.Regression), 1, nil
			}
			return events("pass", j.Regression), 0, nil
		case measureScript:
			builds++
			return simulated(ctx, image, src, script, args...)
		case tagScript:
			if tests != 2 || builds != 6 || len(args) > 0 || !bytes.Equal(src, trusted) || image != j.Image {
				t.Fatal("benchmark had untrusted inputs, incorrect image or invalid order")
			}
			benchmarks++
			return out, 0, nil
		default:
			t.Fatal("unexpected executor call")
		}
		return nil, -1, errBackend
	}
	r, err := validate(t.Context(), base, j, run)
	if err != nil || benchmarks != 1 || CheckResult(j, r) != nil {
		t.Fatal(r.Summary, err)
	}
	md := r.TagCosts.Markdown()
	for _, want := range []string{"1 KiB", "64 B", "32 B", "32 MB", "|Wall (µs)|2.000|1.000|-1.000|", "|Process CPU (µs)|1.000|0.500|-0.500|", "|Heap allocations|8.000|6.000|-2.000|"} {
		if !strings.Contains(md, want) {
			t.Fatalf("missing %q in %s", want, md)
		}
	}
	for name, change := range map[string]func(*TagCosts){
		"toolchain":           func(x *TagCosts) { x.Toolchain = "go1.25.16" },
		"batch":               func(x *TagCosts) { x.Batch = 0 },
		"samples":             func(x *TagCosts) { x.After = nil },
		"wall":                func(x *TagCosts) { x.Before[1].NS = 0 },
		"cpu":                 func(x *TagCosts) { x.After[0].CPU = -1 },
		"wall bound":          func(x *TagCosts) { x.After[1].NS = 240e9 + 1 },
		"cpu bound":           func(x *TagCosts) { x.Before[0].CPU = 480e6 + 1 },
		"baseline width":      func(x *TagCosts) { x.BeforeBytes = 32 },
		"candidate width":     func(x *TagCosts) { x.AfterBytes = 64 },
		"missing allocations": func(x *TagCosts) { x.AfterAllocs = nil },
		"allocations":         func(x *TagCosts) { x.BeforeAllocs[2] = 0 },
		"allocations bound":   func(x *TagCosts) { x.AfterAllocs[0] = 1<<30 + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			_, _, bad := rawTagFixture()
			change(&bad)
			test := r
			test.TagCosts = &bad
			if CheckResult(j, test) == nil {
				t.Fatal("invalid result accepted")
			}
		})
	}
	r.TagCosts = nil
	if CheckResult(j, r) == nil || !strings.Contains(r.TagCosts.Markdown(), "unavailable") {
		t.Fatal("missing measurement accepted")
	}
}

func TestRawTagBenchmarkBoundaries(t *testing.T) {
	base, j, m := rawTagFixture()
	bad := j
	bad.TagBench = false
	if bad.valid() {
		t.Fatal("required benchmark disabled")
	}
	bad = j
	bad.Runtime = "node"
	if bad.valid() {
		t.Fatal("Go benchmark on non-Go job")
	}
	_, other := fixture()
	other.TagBench = true
	if _, err := benchmarkTags(t.Context(), other, nil); !errors.Is(err, errContract) {
		t.Fatal("unexpected benchmark on unrelated job")
	}
	other.TagBench = false
	r, err := validate(t.Context(), base, other, simulated)
	if err != nil {
		t.Fatal(err)
	}
	r.TagCosts = &m
	if CheckResult(other, r) == nil {
		t.Fatal("unrequested measurement accepted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := benchmarkTags(ctx, j, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{nil, []byte("{}"), bytes.Repeat([]byte(" "), 8193)} {
		if _, err := benchmarkTags(t.Context(), j, func(context.Context, string, []byte, string, ...string) ([]byte, int, error) { return raw, 0, nil }); err == nil {
			t.Fatal("invalid worker output accepted")
		}
	}
}

// Exercise the same embedded standard-library program without requiring Docker.
// Only trusted fixture bytes are written into the new directory.
func TestRawTagBenchmarkProgram(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("requires getrusage")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "tagcost.go"), tagBenchmark, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "go", "run", "-buildvcs=false", "tagcost.go")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOENV=off", "GOFLAGS=", "GOPROXY=off", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("benchmark failed %v: %s", err, output)
	}
	var m TagCosts
	if err := json.Unmarshal(output, &m); err != nil || !m.matches(true) || m.Toolchain != runtime.Version() {
		t.Fatalf("unexpected benchmark evidence %v %s", err, output)
	}
	t.Log(m.Markdown())
}
