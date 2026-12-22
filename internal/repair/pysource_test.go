package repair_test

import (
	"bytes"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

const pythonModule = "# Private repository notes.\nimport hashlib as hashes\n\n\ndef fingerprint(payload: memoryview) -> str:\n    return hashes.sha256(payload.obj).hexdigest()\n# Preserve this comment.\n"
const pythonBody = "md = hashes.sha256(payload)\nreturn md.hexdigest()"
const pythonRegression = "src/test_item_ciphermend.py"

func pythonGoal(t *testing.T, source string) (string, repair.Goal) {
	t.Helper()
	g := repair.Goal{Kind: repair.PythonSourcePatch, RequireModel: true, Path: "src/item.py", SHA: repair.Hash([]byte(source)),
		Export: "fingerprint", Algorithm: "sha256", Encoding: "hex"}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "src"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, g.Path), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	return root, g
}

func pythonPlan(t *testing.T, root string, g repair.Goal) repair.Candidate {
	t.Helper()
	var report inventory.Report
	report.Coverage.TypeScript = 1 // Other repository languages must not select this job's runtime.
	plans, err := repair.Generate(root, config.Defaults(), &report, nil, []repair.Goal{g, g})
	if err != nil || len(plans) != 1 || len(report.Findings) != 1 {
		t.Fatalf("expected one Python plan, got %d, %v, %v", len(plans), err, report.Gaps)
	}
	p := plans[0]
	if !p.SourcePatch() || !p.Goal.PythonSource() || p.Files != nil || p.TypeScript || p.Runtime != "python" ||
		p.TestPath != pythonRegression || p.Regression != "TestDigestContract" || p.Finding.Scope != "integration" ||
		!strings.Contains(p.Finding.Description, "memoryview") {
		t.Fatal("wrong job or premature source replacement")
	}
	return p
}

func TestPythonSourceBodyAndOracle(t *testing.T) {
	root, g := pythonGoal(t, pythonModule)
	p := pythonPlan(t, root, g)
	want := map[string]string{"task": g.Kind, "input": "memoryview", "algorithm": "sha256", "encoding": "hex",
		"param": "payload", "factory": "hashes.sha256"}
	if !maps.Equal(p.ModelMetadata(), want) {
		t.Fatal("unexpected model metadata")
	}
	if _, err := p.WithProgram("VIEW|SHA256|HEX"); err == nil {
		t.Fatal("used typed fallback")
	}
	got, summary, err := p.WithSource(pythonBody)
	expected := strings.Replace(pythonModule, "return hashes.sha256(payload.obj).hexdigest()", "md = hashes.sha256(payload)\n    return md.hexdigest()", 1)
	if err != nil || summary != "VIEW|SHA256|HEX" || len(got.Files) != 2 || string(got.Files[g.Path]) != expected {
		t.Fatal("changed bytes outside the body or lost model-authored logic", err)
	}
	regression := string(got.Files[p.TestPath])
	if !strings.Contains(regression, "def TestDigestContract(subject):\n") || !strings.HasSuffix(regression, "        self.assertTrue(TestDigestContract(subject))\n") ||
		strings.Count(regression, "subject.fingerprint(view)") != 3 || strings.Count(regression, "return False") != 3 ||
		strings.Contains(regression, "hashlib") || !strings.Contains(regression, `Path(__file__).with_name("item.py")`) {
		t.Fatal("regression did not use a separate standard-library oracle")
	}
	for _, expected := range []string{
		"memoryview(bytes([1, 2]))[1:-1]", "memoryview(bytes([1, 97, 98, 99, 2]))[1:-1]",
		"memoryview(bytes([1, 0, 255, 128, 1, 2]))[1:-1]",
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
	} {
		if !strings.Contains(regression, expected) {
			t.Errorf("missing %q in regression", expected)
		}
	}
	second, summary, err := p.WithSource("state = hashes.sha256()\nstate.update(payload.tobytes())\nreturn state.hexdigest()\n")
	if err != nil || summary != "VIEW|COPY|SHA256|HEX" || !bytes.Equal(second.Files[p.TestPath], got.Files[p.TestPath]) ||
		!strings.Contains(string(second.Files[g.Path]), "\n    state.update(payload.tobytes())\n    return state.hexdigest()\n# Preserve") {
		t.Fatal("unexpected copy or regression change", err)
	}
	job := second.Job(1, strings.Repeat("a", 40), "worker", config.Defaults())
	if job.Runtime != "python" || job.TypeScript || job.DigestBench == nil || !job.DigestBench.Copy ||
		job.DigestBench.Algorithm != "sha256" || job.DigestBench.Encoding != "hex" {
		t.Fatal("unexpected worker contract")
	}
	job.Files[g.Path][0] ^= 1
	if bytes.Equal(job.Files[g.Path], second.Files[g.Path]) {
		t.Fatal("worker received mutable candidate source")
	}
	if _, _, err := second.WithSource(pythonBody); err == nil {
		t.Fatal("rewrote a finalized proposal")
	}
	if src, err := os.ReadFile(filepath.Join(root, g.Path)); err != nil || string(src) != pythonModule {
		t.Fatal("edited the checkout")
	}
}

func TestPythonSourceAliases(t *testing.T) {
	for _, tc := range []struct{ imp, factory, alg string }{
		{"import hashlib", "hashlib.sha256", "sha256"},
		{"import hashlib as _h", "_h.sha384", "sha384"},
		{"from hashlib import sha512", "sha512", "sha512"},
		{"from hashlib import sha384 as make_digest", "make_digest", "sha384"},
	} {
		src := tc.imp + "\r\n\r\ndef fingerprint(window):\r\n  return " + tc.factory + "(window.obj).hexdigest()"
		root, g := pythonGoal(t, src)
		g.Algorithm = tc.alg
		p := pythonPlan(t, root, g)
		if p.ModelMetadata()["param"] != "window" || p.ModelMetadata()["factory"] != tc.factory {
			t.Fatal("wrong Python alias")
		}
		body := "chunk = bytes(window)\nreturn " + tc.factory + "(chunk).hexdigest()"
		got, program, err := p.WithSource(body)
		want := strings.Replace(src, "return ", "chunk = bytes(window)\r\n  return ", 1)
		want = strings.Replace(want, "window.obj", "chunk", 1)
		if err != nil || program != "VIEW|COPY|"+strings.ToUpper(tc.alg)+"|HEX" || string(got.Files[g.Path]) != want {
			t.Fatalf("lost indentation/line endings or changed algorithm, %v", err)
		}
		if _, _, err := p.WithSource("return hashlib.sha512(window).hexdigest()"); err == nil {
			t.Fatal("accepted unbound factory")
		}
	}
}

func TestPythonRejectOversizedEditedModule(t *testing.T) {
	src := "# " + strings.Repeat("a", 16384-len(pythonModule)-3) + "\n" + pythonModule
	root, g := pythonGoal(t, src)
	// A cross-language sibling must not shadow the Python source.
	if err := os.WriteFile(filepath.Join(root, "src/item.js"), []byte("export {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p := pythonPlan(t, root, g)
	if _, _, err := p.WithSource(pythonBody); err == nil {
		t.Fatal("allowed an edited module larger than the source budget")
	}
}

func TestPythonRejectChangedScope(t *testing.T) {
	root, goal := pythonGoal(t, pythonModule)
	p := pythonPlan(t, root, goal)
	for _, mutate := range []func(*repair.Candidate){
		func(p *repair.Candidate) { p.Goal.SHA = strings.Repeat("0", 64) },
		func(p *repair.Candidate) { p.Goal.Path = "other.py" },
		func(p *repair.Candidate) { p.Goal.Export = "other" },
		func(p *repair.Candidate) { p.Goal.Algorithm = "sha512" },
		func(p *repair.Candidate) { p.Goal.RequireModel = false },
		func(p *repair.Candidate) { p.Finding.Scope = "core-library" },
		func(p *repair.Candidate) { p.Finding.Path = "other.py" },
		func(p *repair.Candidate) { p.Private = true },
		func(p *repair.Candidate) { p.TypeScript = true },
		func(p *repair.Candidate) { p.Runtime = "node" },
		func(p *repair.Candidate) { p.TestPath = "other.py" },
		func(p *repair.Candidate) { p.Regression = "TestOther" },
	} {
		q, g := p, goal
		q.Goal = &g
		mutate(&q)
		if _, _, err := q.WithSource(pythonBody); err == nil {
			t.Fatal("generated after scope mutation")
		}
		if g != goal && q.ModelMetadata() != nil {
			t.Fatal("sent context after contract mutation")
		}
	}
	for _, bad := range []string{
		"DEFER", "VIEW|SHA256|HEX", "import os\n" + pythonBody, pythonBody + "; print(payload)",
		"return hashes.sha512(payload).hexdigest()", "return hashes.sha256(payload.obj).hexdigest()",
	} {
		if _, _, err := p.WithSource(bad); err == nil {
			t.Fatal("accepted untrusted edit")
		}
	}
}

func TestPythonRejectUnsupportedModules(t *testing.T) {
	change := func(old, new string) string { return strings.ReplaceAll(pythonModule, old, new) }
	for _, source := range []string{
		"", "import hashlib", pythonModule + pythonModule, "# coding: utf-7\n" + pythonModule,
		"# coding=latin1\n" + pythonModule, "\ufeff" + pythonModule, "# \u202e\n" + pythonModule,
		"import os\n" + pythonModule, pythonModule + "hashes.sha256 = lambda data: None\n",
		change("def ", "@wrapper\ndef "), change("def ", "async def "), change("payload", "hashes"),
		change("payload", "bytes"), change("payload", "fingerprint"), change("payload", "K"),
		change("hashes", "memoryview"), change("hashes", "fingerprint"), change("hashes", "async"),
		change("import hashlib as hashes", "from elsewhere import hashlib as hashes"),
		change("import hashlib as hashes", "from hashlib import sha512 as hashes"),
		change("memoryview", "bytes"), change("memoryview", "hook()"), change("memoryview", "memoryview=hook()"),
		change("-> str", "-> bytes"), change("fingerprint", "different"), change("return ", "check(); return "),
		change("return ", "if ready():\n        return "), change("payload.obj", "other.obj"),
		change("payload.obj", "payload"), change("payload.obj", "payload.obj[:]"), change("sha256", "sha384"),
		change("hexdigest()", "digest()"), change("    return", "\treturn"), change("    return", "return"),
		change("return", "return \\\n"), change("hexdigest()", "hexdigest() # comment"),
		strings.Repeat("# a\n", 4096) + pythonModule,
	} {
		root, g := pythonGoal(t, source)
		plans, err := repair.Generate(root, config.Defaults(), &inventory.Report{}, nil, []repair.Goal{g})
		if err != nil || len(plans) != 0 {
			t.Errorf("unexpected plan/error for %q: %v", source[:min(len(source), 160)], err)
		}
	}
}

func TestPythonGoalBoundaries(t *testing.T) {
	root, g := pythonGoal(t, pythonModule)
	for _, modify := range []func(*repair.Goal){
		func(g *repair.Goal) { g.RequireModel = false },
		func(g *repair.Goal) { g.Encoding = "base64" },
		func(g *repair.Goal) { g.Algorithm = "sha1" },
		func(g *repair.Goal) { g.Path = "item.pyi" },
		func(g *repair.Goal) { g.Path = "../item.py" },
		func(g *repair.Goal) { g.Path = "test_item.py" },
		func(g *repair.Goal) { g.Export = "__getattr__" },
		func(g *repair.Goal) { g.SHA = strings.Repeat("x", 64) },
	} {
		bad := g
		modify(&bad)
		data, _ := json.Marshal([]repair.Goal{bad})
		if _, err := repair.LoadGoals(data); err == nil {
			t.Errorf("accepted invalid contract %+v", bad)
		}
	}
	for _, name := range []string{"hashlib.py", "src/HashLib.py", "src/_sha2.so", "src/_hashlib.abi3.so",
		"src/item.pyi", "src/item.pyc", pythonRegression, "src/TEST_ITEM_CIPHERMEND.PY"} {
		root, g := pythonGoal(t, pythonModule)
		if err := os.WriteFile(filepath.Join(root, name), []byte("pass\n"), 0600); err != nil {
			t.Fatal(err)
		}
		plans, err := repair.Generate(root, config.Defaults(), &inventory.Report{}, nil, []repair.Goal{g})
		if err != nil || len(plans) != 0 {
			t.Errorf("unexpected plan/error for shadow %s: %v", name, err)
		}
	}
	if err := os.Symlink("src", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	alias, stale := g, g
	alias.Path, stale.SHA = "link/item.py", strings.Repeat("a", 64)
	plans, err := repair.Generate(root, config.Defaults(), &inventory.Report{}, nil, []repair.Goal{alias, stale})
	if err != nil || len(plans) != 0 {
		t.Fatal("followed symlink or used stale source")
	}
	for _, blocked := range []string{g.Path, pythonRegression} {
		c := config.Defaults()
		c.Scope.Exclude = []string{blocked}
		plans, err = repair.Generate(root, c, &inventory.Report{}, nil, []repair.Goal{g})
		if err != nil || len(plans) != 0 {
			t.Fatal("ignored excluded path")
		}
	}
	report := inventory.Report{Decisions: []inventory.Decision{{Path: g.Path, State: "confirmed"}}}
	plans, err = repair.Generate(root, config.Defaults(), &report, nil, []repair.Goal{g})
	if err != nil || len(plans) != 0 {
		t.Fatal("bypassed confirmed advisory binding")
	}
}
