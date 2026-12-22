package worker

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	pythonToolchain = regexp.MustCompile(`^python3\.13\.(0|[1-9][0-9]*)$`)
	pythonPath      = regexp.MustCompile(`^([A-Za-z0-9_][A-Za-z0-9_-]*/)*[A-Za-z_][A-Za-z0-9_]*\.py$`)
	pythonSuite     = regexp.MustCompile(`^[1-9][0-9]{0,5} [0-9a-f]{64}\n$`)
)

func pythonTest(name string) bool {
	base := path.Base(name)
	return strings.HasSuffix(base, ".py") && (strings.HasPrefix(base, "test") || strings.HasSuffix(base, "_test.py"))
}

// ValidPythonSourcePath excludes test code, package initializers and startup
// hooks. The generated sibling also needs to fit in a regular file name.
func ValidPythonSourcePath(name string) bool {
	if !safeName(name) || !pythonPath.MatchString(name) || pythonTest(name) ||
		len(path.Base(name))+len("test__ciphermend") > 255 || len(name)+len("test__ciphermend") > 1024 {
		return false
	}
	for part := range strings.SplitSeq(strings.ToLower(name), "/") {
		switch part {
		case "test", "tests", "venv", "site-packages", "__pycache__", "node_modules",
			"hashlib.py", "_hashlib.py", "_sha2.py", "_sha256.py", "_sha512.py",
			"__init__.py", "__main__.py", "setup.py", "conftest.py", "sitecustomize.py", "usercustomize.py":
			return false
		}
	}
	return true
}

func PythonTestPath(name string) string {
	if !ValidPythonSourcePath(name) {
		return ""
	}
	return path.Join(path.Dir(name), "test_"+strings.TrimSuffix(path.Base(name), ".py")+"_ciphermend.py")
}

// Do not certify a hashlib change where the application could be importing a
// repository substitute. Refuse prebuilt extension modules and bytecode.
func pythonTests(files snapshot, j Job) ([]string, error) {
	var tests []string
	for name := range files {
		lower := strings.ToLower(name)
		switch path.Ext(lower) {
		case ".pyc", ".pyo", ".pyd", ".so":
			return nil, errSource
		}
		for part := range strings.SplitSeq(lower, "/") {
			switch strings.TrimSuffix(part, ".py") {
			case "hashlib", "_hashlib", "_sha2", "_sha256", "_sha512":
				return nil, errSource
			}
		}
		if name != j.TestPath && pythonTest(name) {
			if !safeName(name) || !pythonPath.MatchString(name) || len(tests) >= 100 {
				return nil, errSource
			}
			tests = append(tests, name)
		}
	}
	slices.Sort(tests)
	return tests, nil
}

//go:embed harness.py
var pythonHarness string

//go:embed digests.py
var pythonDigests string

// Never load site packages, environment settings, startup hooks or the
// working directory during interpreter startup. Only the ordinary unittest
// process adds the project to its import path, after the standard library.
func pythonScript(setup, body string) string {
	return setup + "\nexec python3 -I -S -B - \"$@\" <<'CIPHERMEND_PYTHON'\n" + body + "\nCIPHERMEND_PYTHON\n"
}

var (
	pythonRegressionScript = pythonScript(sandboxSetup, pythonHarness+"\nregression(*sys.argv[1:])")
	pythonSuiteScript      = pythonScript(sandboxSetup, pythonHarness+"\nsuite(sys.argv[1:])")
	pythonMeasureScript    = pythonScript(sandboxSetup, pythonHarness+"\nmeasure()")
	pythonBenchmarkScript  = pythonScript("set -eu", pythonDigests)
)

func validatePython(ctx context.Context, base, candidate snapshot, j Job, run executor, r *Result) error {
	tests, err := pythonTests(base, j)
	if err != nil {
		return err
	}
	var source string
	for name := range j.Files {
		if name != j.TestPath {
			source = name
		}
	}
	var archives [2][]byte
	var previous []byte
	for i, files := range []snapshot{base, candidate} {
		side := []string{"baseline", "candidate"}[i]
		// Give the independent oracle only its exact target and test. No
		// repository test, package initializer or cache can affect it.
		oracle, err := (snapshot{source: files[source], j.TestPath: files[j.TestPath]}).encode()
		if err != nil {
			return err
		}
		out, exit, err := run(ctx, j.Image, oracle, pythonRegressionScript, source, j.TestPath)
		if err != nil {
			return err
		}
		version, verdict, ok := strings.Cut(string(out), " ")
		if exit != 0 || !ok || !pythonToolchain.MatchString(version) || verdict != []string{"fail\n", "pass\n"}[i] {
			return fmt.Errorf("%s Python regression expectations unmet", side)
		}
		if i == 0 {
			r.Toolchain = version
		} else if version != r.Toolchain {
			return errMeasurement
		}
		archives[i], err = files.encode()
		if err != nil {
			return err
		}
		if len(tests) != 0 {
			out, exit, err = run(ctx, j.Image, archives[i], pythonSuiteScript, tests...)
			if err != nil {
				return err
			}
			report, ok := bytes.CutPrefix(out, []byte(version+" "))
			if exit != 0 || !ok || !pythonSuite.Match(report) || i == 1 && !bytes.Equal(report, previous) {
				return fmt.Errorf("%s Python unittest expectations unmet", side)
			}
			previous = report
		}
	}
	r.Runtimes = j.runtimes()
	return measure(ctx, j, run, r, archives[0], archives[1], pythonMeasureScript)
}
