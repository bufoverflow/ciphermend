package worker

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
)

//go:embed digests.cjs
var digestBenchmark string

type DigestBenchmark struct {
	Algorithm string `json:"algorithm"`
	Encoding  string `json:"encoding"`
	Copy      bool   `json:"copy"`
}

func (b *DigestBenchmark) valid() bool {
	return b != nil && (b.Algorithm == "sha256" || b.Algorithm == "sha384" || b.Algorithm == "sha512") &&
		(b.Encoding == "hex" || b.Encoding == "base64" || b.Encoding == "base64url")
}

// Bind every benchmark to the expected source and oracle. A JavaScript
// digest can live in a typed project, so inspect the files themselves.
func (j Job) validDigestJob() bool {
	if !j.DigestBench.valid() || j.Module != "" || j.Signature != nil || j.Regression != "TestDigestContract" ||
		len(j.Files) != 2 || j.Files[j.TestPath] == nil {
		return false
	}
	for name := range j.Files {
		if name == j.TestPath {
			continue
		}
		if j.Runtime == "python" {
			return j.DigestBench.Encoding == "hex" && ValidPythonSourcePath(name) &&
				j.TestPath == PythonTestPath(name) && safeName(j.TestPath) &&
				len(j.Files[name]) > 0 && len(j.Files[name]) <= 1<<20 &&
				len(j.Files[j.TestPath]) > 0 && len(j.Files[j.TestPath]) <= 1<<20
		}
		if !IsTypeScript(name) && !IsTypeScript(j.TestPath) {
			return j.Runtime == "node"
		}
		ext := path.Ext(name)
		return (ext == ".ts" || ext == ".tsx") && j.Runtime == "both" && j.TypeScript &&
			j.DigestBench.Encoding == "hex" && j.TestPath == strings.TrimSuffix(name, ext)+".ciphermend.ts"
	}
	return false
}

// Bind the isolated synthetic benchmark to the checked runtime. For "both"
// require evidence from the compiler and both runtime checks.
func (r Result) digestToolchain() string {
	if r.Runtime == "python" {
		if r.Profile != PythonProfile || r.Compiler != "" || !slices.Equal(r.Runtimes, []string{"python"}) ||
			!pythonToolchain.MatchString(r.Toolchain) {
			return ""
		}
		return r.Toolchain
	}
	if pythonToolchain.MatchString(r.Toolchain) {
		return ""
	}
	if r.Runtime != "both" {
		return r.Toolchain
	}
	if !validJSToolchain("both", r.Toolchain) || !slices.Equal(r.Runtimes, jsRuntimes("both")) ||
		!tsCompiler.MatchString(r.Compiler) {
		return ""
	}
	node, _, _ := strings.Cut(r.Toolchain, "+")
	return node
}

type DigestCosts struct {
	DigestBenchmark
	Toolchain   string       `json:"toolchain"`
	BeforeBytes int          `json:"before_bytes"`
	AfterBytes  int          `json:"after_bytes"`
	Cases       []DigestCase `json:"cases"`
}

// Each sample is a total for Batch operations, including digest encoding.
type DigestCase struct {
	ViewBytes    int             `json:"view_bytes"`
	BackingBytes int             `json:"backing_bytes"`
	Batch        int             `json:"batch"`
	Before       []OperationCost `json:"before"`
	After        []OperationCost `json:"after"`
}

func benchmarkDigests(ctx context.Context, j Job, run executor) (*DigestCosts, error) {
	b := j.DigestBench
	if !b.valid() {
		return nil, errContract
	}
	script := "set -eu\nexec node --input-type=commonjs - \"$1\" \"$2\" \"$3\" <<'BENCHMARK'\n" + digestBenchmark + "\nBENCHMARK\n"
	if j.Runtime == "python" {
		if b.Encoding != "hex" {
			return nil, errContract
		}
		script = pythonBenchmarkScript
	}
	out, code, err := run(ctx, j.Image, nil, script, b.Algorithm, b.Encoding, strconv.FormatBool(b.Copy))
	var costs DigestCosts
	if err != nil || code != 0 || len(out) > 8192 || json.Unmarshal(out, &costs) != nil ||
		(j.Runtime == "python") != pythonToolchain.MatchString(costs.Toolchain) || !costs.matches(b, costs.Toolchain) {
		return nil, errors.New("isolated digest benchmark unavailable")
	}
	return &costs, nil
}

func (m *DigestCosts) matches(b *DigestBenchmark, toolchain string) bool {
	if m == nil || b == nil {
		return m == nil && b == nil
	}
	validRuntime := validJSToolchain("node", toolchain) || pythonToolchain.MatchString(toolchain) && b.Encoding == "hex"
	if !b.valid() || *b != m.DigestBenchmark || !validRuntime || m.Toolchain != toolchain {
		return false
	}
	raw := map[string]int{"sha256": 32, "sha384": 48, "sha512": 64}[b.Algorithm]
	width := raw * 2
	switch b.Encoding {
	case "base64":
		width = base64.StdEncoding.EncodedLen(raw)
	case "base64url":
		width = base64.RawURLEncoding.EncodedLen(raw)
	}
	if m.BeforeBytes != width || m.AfterBytes != width || len(m.Cases) != 2 {
		return false
	}
	for i, c := range m.Cases {
		if c.ViewBytes != [2]int{1024, 1 << 20}[i] || c.BackingBytes != 2*c.ViewBytes || c.Batch != [2]int{1024, 8}[i] {
			return false
		}
		for _, samples := range [][]OperationCost{c.Before, c.After} {
			if len(samples) != repeats {
				return false
			}
			for _, s := range samples {
				if s.NS <= 0 || s.NS > 240e9 || s.CPU <= 0 || s.CPU > 480e6 {
					return false
				}
			}
		}
	}
	return true
}

func (m *DigestCosts) Markdown() string {
	if m == nil || !m.matches(&m.DigestBenchmark, m.Toolchain) {
		return "Digest operation timings are unavailable.\n"
	}
	var out strings.Builder
	mode := "the selected view directly"
	if m.Copy {
		mode = "a copy of the selected view"
	}
	runtime := "Node.js"
	if pythonToolchain.MatchString(m.Toolchain) {
		runtime = "Python hashlib"
	}
	fmt.Fprintf(&out, "Synthetic %s digest benchmark (%s, %s). Encoded output measured %d B before and %d B after. The original hashes the whole backing buffer. The patch hashes %s. The original processes twice as many bytes, so these measurements cannot establish an equal-work speedup or predict production latency.\n\n", runtime, m.Algorithm, m.Encoding, m.BeforeBytes, m.AfterBytes, mode)
	out.WriteString("Median wall time and process CPU per operation in microseconds across three batches after warm-up.\n\n")
	out.WriteString("|View|Backing|Batch|Metric|Before|After|Delta|\n|---|---|---:|---|---:|---:|---:|\n")
	for i, c := range m.Cases {
		view := [2]string{"1 KiB", "1 MiB"}[i]
		beforeNS, beforeCPU := costMedian(c.Before)
		afterNS, afterCPU := costMedian(c.After)
		row := func(label string, a, b int64, scale int) {
			unit := float64(c.Batch * scale)
			fmt.Fprintf(&out, "|%s|%d B|%d|%s|%.3f|%.3f|%+.3f|\n", view, c.BackingBytes, c.Batch, label, float64(a)/unit, float64(b)/unit, float64(b-a)/unit)
		}
		row("Wall", beforeNS, afterNS, 1000)
		row("CPU", beforeCPU, afterCPU, 1)
	}
	return out.String()
}
