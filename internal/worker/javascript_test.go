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

func jsFixture() (snapshot, Job) {
	_, j := fixture()
	j.Runtime = "both"
	j.TestPath = "digest.ciphermend.mjs"
	j.Regression = "TestRawBytes"
	const digest = `export async function digest() {
  const bytes = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array()));
`
	src := snapshot{
		"digest.mjs":        []byte(digest + "return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join(''); }"),
		"existing.test.mjs": []byte(`export async function TestRuntime() { if (!globalThis.crypto?.subtle) throw new Error('no Web Crypto'); }`),
	}
	j.Files = map[string][]byte{
		"digest.mjs": []byte(digest + "return bytes; }"),
		j.TestPath: []byte(`import {digest} from './digest.mjs';
export async function TestRawBytes() {
  const output = await digest();
  if (!(output instanceof Uint8Array) || output.length !== 32) throw new Error('expected 32 bytes');
}`),
	}
	return src, j
}

func npmFixture(t *testing.T) (snapshot, Job) {
	t.Helper()
	_, j := fixture()
	j.Runtime, j.Module, j.From, j.Version, j.Regression = "node", "crypto-js", "4.1.1", "4.2.0", ""
	var pins []struct {
		Name, Version string
		Dist          struct{ Integrity, Tarball string }
	}
	data, err := os.ReadFile("../../tools/js-image/packages.json")
	if err != nil || json.Unmarshal(data, &pins) != nil {
		t.Fatal("missing approved package pins")
	}
	manifest := func(version string) snapshot {
		for _, p := range pins {
			if p.Name != j.Module || p.Version != version {
				continue
			}
			return snapshot{
				"package.json":      []byte(fmt.Sprintf(`{"name":"example","version":"1.0.0","scripts":{"pretest":"exit 11","test":"node suite.cjs","posttest":"exit 12"},"dependencies":{"crypto-js":%q}}`, version)),
				"package-lock.json": []byte(fmt.Sprintf(`{"name":"example","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"example","version":"1.0.0","dependencies":{"crypto-js":%q}},"node_modules/crypto-js":{"version":%q,"resolved":%q,"integrity":%q}}}`, version, version, p.Dist.Tarball, p.Dist.Integrity)),
			}
		}
		t.Fatal("missing approved archive")
		return nil
	}
	src := manifest(j.From)
	src["suite.cjs"] = []byte(`const { SHA256 } = require('crypto-js');
if (SHA256('').toString() !== 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') process.exit(1);`)
	j.Files = manifest(j.Version)
	return src, j
}

func TestDockerJavaScript(t *testing.T) {
	image := os.Getenv("CIPHERMEND_JS_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("set CIPHERMEND_TEST_DOCKER=1 and CIPHERMEND_JS_IMAGE to the approved digest")
	}
	check := func(t *testing.T, src snapshot, j Job) {
		j.Image = image
		r, err := validate(t.Context(), src, j, docker)
		if err != nil || CheckResult(j, r) != nil {
			t.Fatalf("%s validation failed: %v (%s)", j.Runtime, err, r.Summary)
		}
		t.Logf("toolchain %s, baseline %+v, candidate %+v", r.Toolchain, r.Baseline, r.Candidate)
	}
	t.Run("WebCrypto", func(t *testing.T) { src, j := jsFixture(); check(t, src, j) })
	t.Run("Npm", func(t *testing.T) { src, j := npmFixture(t); check(t, src, j) })
}

func jsSimulated(ctx context.Context, image string, src []byte, script string, args ...string) ([]byte, int, error) {
	switch script {
	case jsTestScript:
		var plan jsPlan
		if len(args) != 1 || json.Unmarshal([]byte(args[0]), &plan) != nil {
			return nil, 1, nil
		}
		toolchain, regression := "node24.0.0", ""
		if plan.Runtime == "browser" {
			toolchain += "+chromium140.0.0.1"
		}
		if plan.Regression != "" {
			regression = "pass"
			if bytes.Contains(src, []byte("return Array.from")) {
				regression = "fail"
			}
		}
		return []byte(fmt.Sprintf(`{"runtime":%q,"toolchain":%q,"regression":%q,"count":%d}`, plan.Runtime, toolchain, regression, len(plan.Modules))), 0, nil
	case npmTestScript:
		return nil, 0, nil
	case jsResolveScript:
		if len(args) != 1 || args[0] != "crypto-js" {
			return nil, 1, nil
		}
		if bytes.Contains(src, []byte("4.1.1")) {
			return []byte("crypto-js 4.1.1"), 0, nil
		}
		return []byte("crypto-js 4.2.0"), 0, nil
	case jsMeasureScript:
		return []byte("node24.0.0 100000 99 4096 120034"), 0, nil
	}
	return nil, -1, errBackend
}

func TestJavaScriptMatrix(t *testing.T) {
	for _, runtime := range []string{"node", "browser", "both"} {
		src, j := jsFixture()
		j.Runtime = runtime
		var invoked []string
		run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
			if script == jsTestScript {
				var p jsPlan
				if err := json.Unmarshal([]byte(args[0]), &p); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(p.Modules, []string{j.TestPath, "existing.test.mjs"}) || p.Path != j.TestPath || p.Regression != j.Regression || !bytes.Contains(archive, j.Files[j.TestPath]) {
					t.Fatal("different regression criteria")
				}
				invoked = append(invoked, p.Runtime)
			}
			return jsSimulated(ctx, image, archive, script, args...)
		}
		r, err := validate(t.Context(), src, j, run)
		if err != nil || CheckResult(j, r) != nil || r.Profile != JSProfile || r.Runtime != runtime {
			t.Fatalf("%s: %v", runtime, err)
		}
		expected := []string{runtime, runtime}
		if runtime == "both" {
			expected = []string{"node", "browser", "node", "browser"}
		}
		if !slices.Equal(expected, invoked) || !slices.Equal(r.Runtimes, expected[:len(expected)/2]) {
			t.Fatalf("missing runtime: %v", invoked)
		}
		for _, observed := range [][]string{nil, {"node"}, {"browser"}, {"node", "node"}, {"browser", "node"}, {"node", "browser", "other"}} {
			wrong := r
			wrong.Runtimes = observed
			if !slices.Equal(observed, r.Runtimes) && CheckResult(j, wrong) == nil {
				t.Errorf("accepted %v as evidence of %s", observed, runtime)
			}
		}
		if runtime != "node" {
			wrong := r
			wrong.Toolchain = "node24.0.0"
			if CheckResult(j, wrong) == nil {
				t.Fatal("accepted Node-only toolchain for browser")
			}
		}
		r.Files["go.sum"] = []byte("unexpected")
		if CheckResult(j, r) == nil {
			t.Error("accepted unbound file")
		}
		delete(r.Files, "go.sum")
		r.Runtime = ""
		if CheckResult(j, r) == nil {
			t.Error("accepted absent runtime binding")
		}
	}
}

func TestJavaScriptFailure(t *testing.T) {
	src, j := jsFixture()
	for _, failure := range []string{"baseline-pass", "candidate-fail", "browser-error", "wrong-runtime", "wrong-toolchain", "missing-test"} {
		run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
			if script == jsTestScript && strings.Contains(args[0], `"runtime":"browser"`) {
				switch failure {
				case "baseline-pass":
					return jsSimulated(ctx, image, nil, script, args...)
				case "candidate-fail":
					return jsSimulated(ctx, image, []byte("return Array.from"), script, args...)
				case "browser-error":
					return []byte("private content"), 1, nil
				case "wrong-runtime":
					return []byte(`{"runtime":"node","toolchain":"node24.0.0+chromium140.0.0.1","regression":"fail","count":2}`), 0, nil
				case "wrong-toolchain":
					return []byte(`{"runtime":"browser","toolchain":"node24.0.0","regression":"fail","count":2}`), 0, nil
				case "missing-test":
					return []byte(`{"runtime":"browser","toolchain":"node24.0.0+chromium140.0.0.1","regression":"fail","count":1}`), 0, nil
				}
			}
			return jsSimulated(ctx, image, archive, script, args...)
		}
		r, err := validate(t.Context(), src, j, run)
		if err == nil || r.Passed || r.Files != nil || strings.Contains(r.Summary, "private content") {
			t.Fatalf("%s accepted or leaked source", failure)
		}
	}
}

func TestNpmUpgrade(t *testing.T) {
	src, j := npmFixture(t)
	calls := map[string]int{}
	run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
		calls[script]++
		return jsSimulated(ctx, image, archive, script, args...)
	}
	r, err := validate(t.Context(), src, j, run)
	if err != nil || CheckResult(j, r) != nil || !r.Resolved || calls[npmTestScript] != 2 || calls[jsResolveScript] != 2 || calls[jsMeasureScript] != 6 {
		t.Fatalf("incomplete npm validation: %v", err)
	}
	for _, failed := range []string{jsResolveScript, npmTestScript} {
		reject := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
			if script == failed {
				return []byte("bad package version"), 1, nil
			}
			return jsSimulated(ctx, image, archive, script, args...)
		}
		if _, err := validate(t.Context(), src, j, reject); err == nil {
			t.Fatal("accepted failing npm command")
		}
	}
	for _, name := range []string{".npmrc", "node_modules/pwn/index.js", "package/npm-shrinkwrap.json", "workspace/package.json"} {
		src[name] = []byte("invalid")
		if _, err := validate(t.Context(), src, j, run); err == nil {
			t.Fatalf("accepted %s", name)
		}
		delete(src, name)
	}
	j.Runtime = "both"
	if _, err := validate(t.Context(), src, j, run); err == nil {
		t.Fatal("accepted missing browser tests")
	}
}
