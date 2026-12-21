package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func tsFixture() (snapshot, Job) {
	_, j := fixture()
	j.Runtime, j.TypeScript = "node", true
	j.TestPath, j.Regression = "tests/view.ciphermend.mts", "TestView"
	const original = `import {createHash} from 'node:crypto';
export function digest(view: Uint8Array<ArrayBuffer>): string {
  return createHash('sha256').update(new Uint8Array(view.buffer)).digest('hex');
}`
	src := snapshot{"digest.cts": []byte(original)}
	j.Files = map[string][]byte{
		"digest.cts": []byte(strings.Replace(original, "new Uint8Array(view.buffer)", "view", 1)),
		j.TestPath: []byte(`import {digest} from '../digest.cjs';
export function TestView(): boolean {
  const bytes = new TextEncoder().encode('[abc]').subarray(1, 4);
  return digest(bytes) === 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
}`),
	}
	return src, j
}

func TestTypeScriptContract(t *testing.T) {
	src, j := tsFixture()
	for _, fault := range []string{"", "baseline", "candidate", "changed compiler", "missing compiler"} {
		t.Run("fault="+fault, func(t *testing.T) {
			samples := 0
			run := func(_ context.Context, _ string, archive []byte, script string, args ...string) ([]byte, int, error) {
				baseline := bytes.Contains(archive, []byte("new Uint8Array(view.buffer)"))
				switch script {
				case jsTestScript:
					var plan jsPlan
					if len(args) != 1 || json.Unmarshal([]byte(args[0]), &plan) != nil || !plan.TypeScript || plan.Runtime != "node" || plan.Path != j.TestPath {
						t.Fatal("typed regression lost from runtime plan")
					}
					outcome := "pass"
					if baseline {
						outcome = "fail"
					}
					return []byte(fmt.Sprintf(`{"runtime":"node","toolchain":"node26.0.1","regression":%q,"count":1}`, outcome)), 0, nil
				case tsMeasureScript:
					samples++
					var check struct {
						Files []string
						Node  bool
					}
					if len(args) != 1 || json.Unmarshal([]byte(args[0]), &check) != nil || !check.Node || !slices.Equal(check.Files, []string{"digest.cts", j.TestPath}) {
						t.Fatal("compiler may skip the source or test file")
					}
					if fault == "baseline" && baseline || fault == "candidate" && !baseline {
						return []byte("private project output"), 1, nil
					}
					version := "+typescript6.0.3+esbuild0.28.2"
					if fault == "missing compiler" {
						version = ""
					}
					if fault == "changed compiler" && samples == 6 {
						version = "+typescript6.0.4+esbuild0.28.2"
					}
					return []byte("node26.0.1" + version + " 210 50 9112 20"), 0, nil
				}
				t.Fatal("unexpected execution")
				return nil, 1, nil
			}
			result, err := validate(t.Context(), src, j, run)
			if fault != "" {
				if err == nil || result.Passed || result.Compiler != "" || strings.Contains(result.Summary, "private") || result.Files != nil {
					t.Fatal("accepted incomplete type checking or leaked diagnostics", result)
				}
				return
			}
			if err != nil || CheckResult(j, result) != nil || samples != 6 || result.Compiler != "typescript6.0.3+esbuild0.28.2" {
				t.Fatal(err, result)
			}
			for _, invalid := range []string{"", "typescript6", "typescript6.0.3+esbuild0.28.2\n", "node26.0.1"} {
				wrong := result
				wrong.Compiler = invalid
				if CheckResult(j, wrong) == nil {
					t.Fatal("accepted invalid compiler", invalid)
				}
			}
			downgrade := j
			downgrade.TypeScript = false
			if downgrade.valid() || CheckResult(downgrade, result) == nil {
				t.Fatal("typed source accepted without checking")
			}
		})
	}
}

func TestTypedModuleDiscovery(t *testing.T) {
	src, j := tsFixture()
	for _, name := range []string{"tests/a.test.ts", "other.ciphermend.tsx", "tests/never.d.mts", "skip.spec.cts", "plain.test.cts"} {
		src[name] = []byte("export {}")
	}
	src[j.TestPath] = j.Files[j.TestPath]
	for _, script := range []bool{false, true} {
		want := []string{"other.ciphermend.tsx", j.TestPath}
		if script {
			src["package.json"] = []byte(`{"scripts":{"test":"node --test"}}`)
		} else {
			want = []string{"other.ciphermend.tsx", "plain.test.cts", "tests/a.test.ts", j.TestPath}
		}
		plan, err := javascriptPlan(src, j, "")
		if err != nil || !slices.Equal(plan.Modules, want) {
			t.Fatal(plan, err)
		}
	}
	src["invalid path.ciphermend.tsx"] = []byte("export {}")
	if _, err := javascriptPlan(src, j, ""); err == nil {
		t.Fatal("silently skipped a named test with an unsupported path")
	}
}

func TestDockerTypeScript(t *testing.T) {
	image := os.Getenv("CIPHERMEND_JS_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("requires the pinned TypeScript worker")
	}
	t.Run("ThrowingBaseline", func(t *testing.T) {
		src, j := typedDigestFixture(".ts")
		j.Image = image
		src["src/digest.ts"] = []byte("export async function digest(): Promise<string> { throw new Error('private') }")
		r, err := validate(t.Context(), src, j, docker)
		if err == nil || r.Passed || r.Files != nil || r.Summary != "baseline node test expectations unmet" {
			t.Fatal("treated a thrown error as a digest mismatch", err, r.Summary)
		}
	})
	t.Run("BundlerRedirection", func(t *testing.T) {
		src, j := typedDigestFixture(".ts")
		j.Image = image
		// esbuild prefers a .tsx sibling over .ts for this import.
		src["src/digest.tsx"] = src["src/digest.ts"]
		r, err := validate(t.Context(), src, j, docker)
		if err == nil || r.Passed || r.Files != nil || r.Summary != "baseline node test expectations unmet" {
			t.Fatal("accepted alternate bundled source", err, r.Summary)
		}
	})
	t.Run("CompilerRedirection", func(t *testing.T) {
		src, j := typedDigestFixture(".tsx")
		j.Image = image
		// Runtime checks pass, but TypeScript binds the import to the other file.
		src["src/digest.ts"] = src["src/digest.tsx"]
		r, err := validate(t.Context(), src, j, docker)
		if err == nil || r.Passed || r.Files != nil || !strings.Contains(r.Summary, "baseline TypeScript type check") {
			t.Fatal("accepted alternate type binding", err, r.Summary)
		}
	})
	t.Run("NodeModules", func(t *testing.T) {
		src, j := tsFixture()
		j.Image = image
		r, err := validate(t.Context(), src, j, docker)
		if err != nil || !r.Passed || r.Compiler == "" || !slices.Equal(r.Runtimes, []string{"node"}) {
			t.Fatalf("typed Node.js repair: %v (%s)", err, r.Summary)
		}
	})
	t.Run("TypeError", func(t *testing.T) {
		src, j := tsFixture()
		j.Image = image
		// Both bundles will execute and the runtime checks will pass.
		// Deliberately exclude the source and test and try to disable diagnostics.
		src["tsconfig.json"] = []byte(`{"compilerOptions":{"noCheck":true,"types":["node"],"module":"NodeNext","skipLibCheck":true},"files":["other.ts"]}`)
		src["other.ts"] = []byte("export const value = 1")
		j.Files["digest.cts"] = append(j.Files["digest.cts"], []byte("\nconst invalid: number = 'wrong';")...)
		r, err := validate(t.Context(), src, j, docker)
		if err == nil || r.Passed || r.Compiler != "" || r.Files != nil || !strings.Contains(r.Summary, "candidate TypeScript type check") {
			t.Fatal(err, r.Summary)
		}
	})
	t.Run("Npm", func(t *testing.T) {
		src, j := npmFixture(t)
		j.Image, j.TypeScript = image, true
		src["project.ts"] = []byte("export const api: string = 'crypto-js'")
		r, err := validate(t.Context(), src, j, docker)
		if err != nil || !r.Passed || !r.Resolved || r.Compiler == "" {
			t.Fatal(err, r.Summary)
		}
	})
}
