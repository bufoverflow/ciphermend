package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

func typedDigestFixture(ext string) (snapshot, Job) {
	_, j := fixture()
	j.TypeScript, j.Runtime = true, "both"
	j.TestPath, j.Regression = "src/digest.ciphermend.ts", "TestDigestContract"
	j.DigestBench = &DigestBenchmark{Algorithm: "sha256", Encoding: "hex"}
	const original = `export async function digest(input: Uint8Array<ArrayBuffer>): Promise<string> {
  const bytes = await globalThis.crypto.subtle.digest('SHA-256', input.buffer)
  return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('')
}`
	source := "src/digest" + ext
	src := snapshot{source: []byte(original)}
	j.Files = map[string][]byte{
		source: []byte(strings.Replace(original, "input.buffer", "input", 1)),
		j.TestPath: []byte(`import { digest } from './digest'
export async function TestDigestContract(): Promise<boolean> {
  const input = new Uint8Array([0, 97, 98, 99, 0]).subarray(1, 4)
  return await digest(input) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
}`),
	}
	return src, j
}

func TestTypedDigestJobBoundary(t *testing.T) {
	for _, ext := range []string{".ts", ".tsx"} {
		_, j := typedDigestFixture(ext)
		for _, algorithm := range []string{"sha256", "sha384", "sha512"} {
			j.DigestBench.Algorithm = algorithm
			if !j.valid() {
				t.Fatal("rejected typed digest", ext, algorithm)
			}
		}
	}
	for name, mutate := range map[string]func(*Job){
		"node only":    func(j *Job) { j.Runtime = "node" },
		"browser only": func(j *Job) { j.Runtime = "browser" },
		"no compiler":  func(j *Job) { j.TypeScript = false },
		"non-hex":      func(j *Job) { j.DigestBench.Encoding = "base64" },
		"wrong test":   func(j *Job) { j.Regression = "TestOther" },
		"wrong pair": func(j *Job) {
			j.Files["other.ciphermend.ts"] = j.Files[j.TestPath]
			delete(j.Files, j.TestPath)
			j.TestPath = "other.ciphermend.ts"
		},
		"untyped test": func(j *Job) {
			j.Files["src/digest.ciphermend.mjs"] = j.Files[j.TestPath]
			delete(j.Files, j.TestPath)
			j.TestPath, j.Runtime = "src/digest.ciphermend.mjs", "node"
		},
	} {
		_, j := typedDigestFixture(".tsx")
		mutate(&j)
		if j.valid() {
			t.Errorf("accepted %s", name)
		}
	}
	for _, ext := range []string{".d.ts", ".spec.ts", ".mts", ".cts", ".js", ".mjs"} {
		if _, j := typedDigestFixture(ext); j.valid() {
			t.Errorf("accepted mismatched digest source %q", ext)
		}
	}
	_, js := jsFixture()
	js.TypeScript, js.Regression = true, "TestDigestContract"
	js.DigestBench = &DigestBenchmark{Algorithm: "sha256", Encoding: "hex"}
	if js.valid() {
		t.Fatal("JavaScript digest incorrectly assigned both runtimes")
	}
	js.Runtime = "node"
	if !js.valid() {
		t.Fatal("JavaScript digest rejected in a typed repository")
	}
}

func TestTypedDigestValidation(t *testing.T) {
	for _, ext := range []string{".ts", ".tsx"} {
		t.Run(ext, func(t *testing.T) {
			src, j := typedDigestFixture(ext)
			source := "src/digest" + ext
			src["ambient.test.ts"] = []byte("export function TestAmbient() {}")
			costs := digestFixture()
			costs.Copy = false
			var checks []string
			samples := 0
			run := func(_ context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
				if image != j.Image {
					t.Fatal("unexpected image")
				}
				switch script {
				case jsTestScript:
					var plan jsPlan
					if len(args) != 1 || json.Unmarshal([]byte(args[0]), &plan) != nil || !plan.TypeScript ||
						plan.Path != j.TestPath || plan.DigestSource != source || plan.Regression != j.Regression ||
						!slices.Equal(plan.Modules, []string{j.TestPath, "ambient.test.ts"}) {
						t.Fatal("regression did not lead runtime plan for checked source")
					}
					outcome, toolchain := "pass", costs.Toolchain
					if bytes.Contains(archive, []byte("input.buffer")) {
						outcome = "fail"
					}
					if plan.Runtime == "browser" {
						toolchain += "+chromium145.0.0.0"
					}
					checks = append(checks, plan.Runtime+" "+outcome)
					return []byte(fmt.Sprintf(`{"runtime":%q,"toolchain":%q,"regression":%q,"count":2}`, plan.Runtime, toolchain, outcome)), 0, nil
				case tsMeasureScript:
					samples++
					var plan struct {
						Files                  []string
						DigestSource, TestPath string
					}
					if len(args) != 1 || json.Unmarshal([]byte(args[0]), &plan) != nil || plan.DigestSource != source ||
						plan.TestPath != j.TestPath || !slices.Equal(plan.Files, []string{"ambient.test.ts", j.TestPath, source}) {
						t.Fatal("typed digest was not bound to compiler plan")
					}
					return []byte(costs.Toolchain + "+typescript6.0.3+esbuild0.28.2 300 200 100 100"), 0, nil
				}
				if archive != nil || !strings.Contains(script, digestBenchmark) || !slices.Equal(args, []string{"sha256", "hex", "false"}) {
					t.Fatal("benchmark isolation lost")
				}
				data, err := json.Marshal(costs)
				return data, 0, err
			}
			r, err := validate(t.Context(), src, j, run)
			if err != nil || CheckResult(j, r) != nil || samples != 6 || !slices.Equal(checks, []string{"node fail", "browser fail", "node pass", "browser pass"}) {
				t.Fatal(err, checks, samples, r.Summary)
			}
			if r.OperationHold(300, 600, true) != "" || r.OperationHold(299, 600, true) != operationLatencyHold {
				t.Fatal("wrong operation limits for mixed toolchain")
			}
			for name, mutate := range map[string]func(*Result){
				"compiler":          func(r *Result) { r.Compiler = "" },
				"runtime":           func(r *Result) { r.Runtime = "node" },
				"browser":           func(r *Result) { r.Runtimes = []string{"node"} },
				"toolchain":         func(r *Result) { r.Toolchain = costs.Toolchain },
				"partial":           func(r *Result) { r.Toolchain = costs.Toolchain + "+chromium145" },
				"benchmark":         func(r *Result) { r.DigestCosts = nil },
				"changed benchmark": func(r *Result) { r.DigestCosts.Toolchain = "node20.0.0" },
				"forged benchmark":  func(r *Result) { r.DigestCosts.Toolchain = r.Toolchain },
				"source":            func(r *Result) { r.Files[source] = src[source] },
				"oracle":            func(r *Result) { r.Files[j.TestPath] = []byte("export {}") },
			} {
				wrong := r
				bench := *r.DigestCosts
				wrong.DigestCosts, wrong.Files = &bench, maps.Clone(r.Files)
				mutate(&wrong)
				if CheckResult(j, wrong) == nil {
					t.Errorf("accepted altered %s", name)
				}
				if name != "source" && name != "oracle" && wrong.OperationHold(0, 0, true) != operationEvidenceHold {
					t.Errorf("did not hold altered %s", name)
				}
			}
		})
	}
}
