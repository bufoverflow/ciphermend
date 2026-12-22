package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	pythonSource = "pkg/digest.py"
	pythonOracle = "pkg/test_digest_ciphermend.py"
	pythonUnit   = "pkg/test_units.py"
	pythonVer    = "python3.13.15"
)

func pythonFixture() (snapshot, Job) {
	_, j := fixture()
	j.TypeScript, j.Runtime, j.TestPath, j.Regression = false, "python", pythonOracle, "TestDigestContract"
	j.DigestBench = &DigestBenchmark{Algorithm: "sha256", Encoding: "hex"}
	original := `import hashlib as h

def fingerprint(view: memoryview) -> str:
    return h.sha256(view.obj).hexdigest()
`
	src := snapshot{
		pythonSource: []byte(original),
		pythonUnit: []byte(`import os
import sys
import unittest
from pkg.digest import fingerprint


class Existing(unittest.TestCase):
    def test_complete_view(self):
        self.assertEqual(fingerprint(memoryview(b'abc')), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
        self.assertFalse(os.getenv('ACTIONS_ID_TOKEN_REQUEST_TOKEN'))
        self.assertFalse(os.path.exists('/var/run/docker.sock'))
        self.assertEqual(os.geteuid(), 65534)
        self.assertTrue(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode)
`),
	}
	j.Files = map[string][]byte{
		pythonSource: []byte(strings.Replace(original, "h.sha256(view.obj)", "h.sha256(view)", 1)),
		pythonOracle: []byte(`def TestDigestContract(subject):
    view = memoryview(b'xabc!')[1:-1]
    return subject.fingerprint(view) == 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
`),
	}
	return src, j
}

func pythonSimulated(_ context.Context, _ string, archive []byte, script string, _ ...string) ([]byte, int, error) {
	switch script {
	case pythonRegressionScript:
		verdict := "pass"
		if bytes.Contains(archive, []byte("view.obj")) {
			verdict = "fail"
		}
		return []byte(pythonVer + " " + verdict + "\n"), 0, nil
	case pythonSuiteScript:
		return []byte(pythonVer + " 1 " + strings.Repeat("a", 64) + "\n"), 0, nil
	case pythonMeasureScript:
		return []byte(pythonVer + " 300 200 100 100\n"), 0, nil
	case pythonBenchmarkScript:
		m := digestFixture()
		m.Toolchain, m.Copy = pythonVer, false
		data, err := json.Marshal(m)
		return data, 0, err
	default:
		return nil, 1, errContract
	}
}

func TestPythonPaths(t *testing.T) {
	for source, test := range map[string]string{
		"hashes.py":         "test_hashes_ciphermend.py",
		"src/my-lib/_d2.py": "src/my-lib/test__d2_ciphermend.py",
	} {
		if !ValidPythonSourcePath(source) || PythonTestPath(source) != test {
			t.Errorf("unexpected Python source rejection for %q", source)
		}
	}
	for _, path := range []string{
		"", "./digest.py", "pkg//a.py", "a/../a.py", "/a.py", "a\\b.py", "a.py\x00", "a.py\n",
		"go.mod", ".git/HEAD.py", ".github/a.py", "x/a.pyw", "x/a.pyi", "a.pyo", "x/a.b.py",
		"a-test.py", "1.py", "λ.py", "pkg/a;echo.py", "a/$(true).py", "setup.py", "conftest.py",
		"__main__.py", "__init__.py", "sitecustomize.py", "usercustomize.py", "hashlib.py",
		"pkg/_sha2.py", "pkg/_hashlib.py", "pkg/tests/a.py", "pkg/test/a.py", "test_a.py", "a_test.py",
		"venv/pkg.py", "site-packages/digest.py", "node_modules/a.py", "__pycache__/entry.py",
		strings.Repeat("a", 240) + ".py", strings.Repeat("a/", 505) + "name.py",
	} {
		if ValidPythonSourcePath(path) || PythonTestPath(path) != "" {
			t.Error("accepted invalid path", path)
		}
	}
}

func TestPythonJobBoundary(t *testing.T) {
	_, j := pythonFixture()
	for _, algorithm := range []string{"sha256", "sha384", "sha512"} {
		j.DigestBench.Algorithm = algorithm
		if !j.valid() || j.Profile() != PythonProfile || !slices.Equal(j.runtimes(), []string{"python"}) {
			t.Fatal("invalid Python job", algorithm)
		}
	}
	for name, corrupt := range map[string]func(*Job){
		"image tag":           func(j *Job) { j.Image = "python:3.13" },
		"missing digest":      func(j *Job) { j.DigestBench = nil },
		"encoding":            func(j *Job) { j.DigestBench.Encoding = "base64" },
		"algorithm":           func(j *Job) { j.DigestBench.Algorithm = "sha3_256" },
		"algorithm injection": func(j *Job) { j.DigestBench.Algorithm = "sha256\nfoo" },
		"module":              func(j *Job) { j.Module = "test" },
		"dependency":          func(j *Job) { j.Version = "1.2.3" },
		"tag":                 func(j *Job) { j.TagBench = true },
		"compiler":            func(j *Job) { j.TypeScript = true },
		"node":                func(j *Job) { j.Runtime = "node" },
		"go":                  func(j *Job) { j.Runtime = "" },
		"wrong regression":    func(j *Job) { j.Regression = "TestOther" },
		"wrong pair": func(j *Job) {
			delete(j.Files, pythonOracle)
			j.TestPath = "pkg/test_other_ciphermend.py"
			j.Files[j.TestPath] = []byte("pass")
		},
		"wrong source": func(j *Job) {
			delete(j.Files, pythonSource)
			j.Files["pkg/digest.ts"] = []byte("pass")
		},
		"extra file":     func(j *Job) { j.Files[pythonUnit] = []byte("pass") },
		"missing oracle": func(j *Job) { delete(j.Files, pythonOracle) },
		"empty oracle":   func(j *Job) { j.Files[pythonOracle] = []byte{} },
		"empty source":   func(j *Job) { j.Files[pythonSource] = []byte{} },
		"huge file":      func(j *Job) { j.Files[pythonSource] = make([]byte, 1<<20+1) },
	} {
		_, j := pythonFixture()
		corrupt(&j)
		if j.valid() {
			t.Error("accepted", name)
		}
	}
}

func TestPythonSnapshotBoundary(t *testing.T) {
	for _, name := range []string{
		"hashlib.py", "src/_hashlib/__init__.py", "vendor/hashlib/__init__.py", "pkg/_sha256.py",
		"pkg/_sha512.py", "_sha2.py", "__pycache__/module.pyc", "hashlib.pyo", "other.pyd",
		"pkg/_hashlib.cpython-313-x86_64-linux-gnu.so", "pkg/test_bad;name.py", pythonOracle,
	} {
		src, j := pythonFixture()
		src[name] = []byte("pass")
		if r, err := validate(t.Context(), src, j, nil); err == nil || r.Passed || r.Files != nil {
			t.Error("accepted unsupported file", name)
		}
	}
	src, j := pythonFixture()
	delete(src, pythonSource)
	if _, err := validate(t.Context(), src, j, nil); err == nil {
		t.Fatal("accepted new source")
	}
	for i := range 101 {
		src["tests/test_"+strings.Repeat("a", i)+".py"] = []byte("pass")
	}
	if _, err := pythonTests(src, j); err == nil {
		t.Fatal("accepted unbounded test list")
	}
}

func TestPythonIsolationAndEvidence(t *testing.T) {
	src, j := pythonFixture()
	src["private.txt"] = []byte("unrelated")
	checks := map[string]int{}
	run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
		if image != j.Image || !strings.Contains(script, "exec python3 -I -S -B - \"$@\"") ||
			strings.Contains(script, "pip install") || strings.Contains(script, pythonSource) {
			t.Fatal("untrusted interpreter invocation")
		}
		checks[script]++
		switch script {
		case pythonRegressionScript:
			if !slices.Equal(args, []string{pythonSource, pythonOracle}) || bytes.Contains(archive, []byte("unrelated")) ||
				bytes.Contains(archive, []byte(pythonUnit)) || !bytes.Contains(archive, j.Files[pythonOracle]) {
				t.Fatal("regression did not receive an isolated source pair")
			}
		case pythonSuiteScript:
			if !slices.Equal(args, []string{pythonUnit}) || !bytes.Contains(archive, src[pythonUnit]) {
				t.Fatal("ordinary tests did not receive repository files")
			}
		case pythonMeasureScript:
			if len(args) != 0 || !bytes.Contains(archive, src[pythonUnit]) || !bytes.Contains(archive, j.Files[pythonOracle]) {
				t.Fatal("incorrect compilation input")
			}
		case pythonBenchmarkScript:
			if archive != nil || !slices.Equal(args, []string{"sha256", "hex", "false"}) || strings.Contains(script, pythonHarness) {
				t.Fatal("benchmark isolation lost")
			}
		default:
			t.Fatal("unknown worker command")
		}
		return pythonSimulated(ctx, image, archive, script, args...)
	}
	r, err := validate(t.Context(), src, j, run)
	if err != nil || CheckResult(j, r) != nil || checks[pythonRegressionScript] != 2 || checks[pythonSuiteScript] != 2 ||
		checks[pythonMeasureScript] != 6 || checks[pythonBenchmarkScript] != 1 || !strings.Contains(r.DigestCosts.Markdown(), "Python hashlib") {
		t.Fatal("incomplete Python validation", err)
	}
	if r.OperationHold(300, 600, true) != "" || r.OperationHold(299, 600, true) != operationLatencyHold ||
		r.OperationHold(300, 599, true) != operationCPUHold {
		t.Fatal("operation limits were not applied")
	}
	for name, corrupt := range map[string]func(*Result){
		"profile":           func(r *Result) { r.Profile = JSProfile },
		"runtime":           func(r *Result) { r.Runtime = "node" },
		"runtimes":          func(r *Result) { r.Runtimes = nil },
		"compiler":          func(r *Result) { r.Compiler = "typescript6.0.3+esbuild0.28.2" },
		"wrong benchmark":   func(r *Result) { r.DigestCosts.Toolchain = "python3.13.12" },
		"no benchmark":      func(r *Result) { r.DigestCosts = nil },
		"wrong interpreter": func(r *Result) { r.DigestCosts.Toolchain, r.Toolchain = "node22.1.0", "node22.1.0" },
		"minor version":     func(r *Result) { r.DigestCosts.Toolchain, r.Toolchain = "python3.12.3", "python3.12.3" },
	} {
		wrong := r
		bench := *r.DigestCosts
		wrong.DigestCosts = &bench
		corrupt(&wrong)
		if CheckResult(j, wrong) == nil || wrong.OperationHold(0, 0, true) != operationEvidenceHold {
			t.Error("accepted", name)
		}
	}
	for _, name := range []string{pythonOracle, pythonSource, "other.py"} {
		wrong := r
		wrong.Files = maps.Clone(r.Files)
		wrong.Files[name] = []byte("pass")
		if CheckResult(j, wrong) == nil {
			t.Error("accepted altered file", name)
		}
	}
}

func TestPythonWithoutOrdinaryTests(t *testing.T) {
	src, j := pythonFixture()
	delete(src, pythonUnit)
	calls := 0
	run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
		switch script {
		case pythonSuiteScript:
			t.Fatal("claimed to run an absent unittest suite")
		case pythonRegressionScript:
			calls++
		}
		return pythonSimulated(ctx, image, archive, script, args...)
	}
	if r, err := validate(t.Context(), src, j, run); err != nil || CheckResult(j, r) != nil || calls != 2 {
		t.Fatal("missing independent evidence", err, calls)
	}
}

func TestPythonFailedEvidence(t *testing.T) {
	for _, tt := range []struct {
		name, phase, response string
		call, exit            int
	}{
		{"baseline pass", pythonRegressionScript, pythonVer + " pass\n", 1, 0},
		{"candidate fail", pythonRegressionScript, pythonVer + " fail\n", 2, 0},
		{"abnormal baseline exit", pythonRegressionScript, pythonVer + " fail\n", 1, 1},
		{"forged report", pythonRegressionScript, "SECRET\n" + pythonVer + " fail\n", 1, 0},
		{"wrong version", pythonRegressionScript, "python3.13.8 pass\n", 2, 0},
		{"empty tests", pythonSuiteScript, pythonVer + " 0 " + strings.Repeat("a", 64) + "\n", 1, 0},
		{"substituted tests", pythonSuiteScript, pythonVer + " 1 " + strings.Repeat("c", 64) + "\n", 2, 0},
		{"ordinary failure", pythonSuiteScript, "SECRET\n", 1, 1},
		{"compiled version", pythonMeasureScript, "python3.12.1 1 2 3 4\n", 1, 0},
		{"extra measurement", pythonMeasureScript, pythonVer + " 1 2 3 4 SECRET\n", 6, 0},
		{"benchmark failure", pythonBenchmarkScript, "SECRET\n", 1, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			src, j := pythonFixture()
			calls := 0
			run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
				if script == tt.phase {
					calls++
					if calls == tt.call {
						return []byte(tt.response), tt.exit, nil
					}
				}
				return pythonSimulated(ctx, image, archive, script, args...)
			}
			if r, err := validate(t.Context(), src, j, run); err == nil || r.Passed || r.Files != nil || strings.Contains(r.Summary, "SECRET") {
				t.Fatal("accepted or exposed invalid evidence")
			}
		})
	}
}

func TestDockerPython(t *testing.T) {
	image := os.Getenv("CIPHERMEND_PYTHON_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("preload a pinned CIPHERMEND_PYTHON_IMAGE and set CIPHERMEND_TEST_DOCKER=1")
	}
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "must-not-reach-tests")
	src, j := pythonFixture()
	j.Image = image
	src["sitecustomize.py"] = []byte("raise RuntimeError('startup hook loaded')")
	src["old.py"] = j.Files[pythonSource]
	src["test_old_ciphermend.py"] = j.Files[pythonOracle]
	result, err := validate(t.Context(), src, j, docker)
	if err != nil || CheckResult(j, result) != nil {
		t.Fatalf("Python validation: %v, summary %s", err, result.Summary)
	}
	t.Logf("%s baseline %+v candidate %+v", result.Toolchain, result.Baseline, result.Candidate)

	for _, algorithm := range []string{"sha384", "sha512"} {
		j.DigestBench.Algorithm, j.DigestBench.Copy = algorithm, true
		if m, err := benchmarkDigests(t.Context(), j, docker); err != nil || !m.matches(j.DigestBench, result.Toolchain) {
			t.Fatal("copy benchmark", algorithm, err)
		}
	}
	for name, incorrect := range map[string]string{
		"exception":     "raise ValueError('SECRET')",
		"falsey":        "return 0",
		"wrong verdict": "return True",
		"import hook":   "import sitecustomize\n    return False",
	} {
		t.Run(name, func(t *testing.T) {
			src, j := pythonFixture()
			j.Image = image
			j.Files[pythonOracle] = []byte("def TestDigestContract(subject):\n    " + incorrect + "\n")
			if r, err := validate(t.Context(), src, j, docker); err == nil || r.Passed ||
				r.Summary != "baseline Python regression expectations unmet" {
				t.Error("accepted or leaked invalid negative control", r.Summary)
			}
		})
	}
	for name, test := range map[string]string{
		"mixed collection": "import unittest\nclass Good(unittest.TestCase):\n    def test_one(self): pass\nclass TestOther:\n    def test_two(self): pass\n",
		"uncollected":      "def test_func():\n    pass\n",
		"skipped":          "import unittest\nclass MyTest(unittest.TestCase):\n    @unittest.skip('skip')\n    def test_skipped(self): pass\n",
		"missing import":   "import this_dependency_is_missing\n",
		"early exit":       "import os\nos._exit(0)\n",
	} {
		t.Run(name, func(t *testing.T) {
			src, j := pythonFixture()
			j.Image = image
			src[pythonUnit] = []byte(test)
			if r, err := validate(t.Context(), src, j, docker); err == nil || r.Passed ||
				r.Summary != "baseline Python unittest expectations unmet" {
				t.Error("accepted invalid suite", r.Summary)
			}
		})
	}
}
