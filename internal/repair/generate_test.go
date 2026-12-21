package repair_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

const digestModule = `import { createHash } from 'node:crypto'
export function digest(data) { return createHash('sha256').update(data.buffer).digest('hex') }
`

func digestGoal(t *testing.T, source string) (string, config.Config, inventory.Report, repair.Goal) {
	t.Helper()
	root := t.TempDir()
	goal := repair.Goal{Path: "digest.mjs", SHA: repair.Hash([]byte(source)), Export: "digest", Algorithm: "sha256", Encoding: "hex"}
	if err := os.WriteFile(filepath.Join(root, goal.Path), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	c := config.Defaults()
	c.Validation.JavaScript = "node"
	r, err := inventory.Scan(t.Context(), root, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return root, c, r, goal
}

func TestGenerateDigestContract(t *testing.T) {
	for _, pair := range []struct{ algo, encoding string }{
		{"sha256", "hex"}, {"sha384", "base64"}, {"sha512", "base64url"},
	} {
		t.Run(pair.algo, func(t *testing.T) {
			src := strings.NewReplacer("sha256", pair.algo, "hex", pair.encoding).Replace(digestModule)
			root, c, r, goal := digestGoal(t, src)
			goal.Algorithm, goal.Encoding = pair.algo, pair.encoding
			plans, err := repair.Generate(root, c, &r, nil, []repair.Goal{goal})
			if err != nil || len(plans) != 1 {
				t.Fatalf("expected one synthesized repair, got %d, %v, %v", len(plans), err, r.Gaps)
			}
			p := plans[0]
			if p.Finding.Path != goal.Path || p.Finding.Scope != "integration" || p.Runtime != "node" || p.Regression != "TestDigestContract" ||
				len(p.Files) != 2 || !worker.ValidJSTestPath(p.TestPath) || !bytes.Contains(p.Files[p.TestPath], []byte(p.Regression)) {
				t.Fatalf("wrong scope or regression for %s", goal.Path)
			}
			if pair.algo == "sha256" && !bytes.Contains(p.Files[p.TestPath], []byte("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
				t.Fatal("missing reference SHA-256 digest of abc in the regression")
			}
			var first []byte
			for _, prefix := range []string{"VIEW|", "VIEW|COPY|"} {
				pipeline := prefix + strings.ToUpper(pair.algo) + "|" + strings.ToUpper(pair.encoding)
				chosen, err := p.WithProgram(pipeline)
				if err != nil {
					t.Fatalf("valid program %s failed: %v", pipeline, err)
				}
				out := chosen.Files[goal.Path]
				expected := "data"
				if prefix == "VIEW|COPY|" {
					expected = "new Uint8Array(data)"
				}
				if string(out) != strings.Replace(src, "data.buffer", expected, 1) ||
					!bytes.Equal(chosen.Files[p.TestPath], p.Files[p.TestPath]) || len(chosen.Files) != 2 {
					t.Fatalf("program %s did not preserve the approved contract", pipeline)
				}
				if first != nil && bytes.Equal(first, out) {
					t.Fatal("COPY should select a different implementation")
				}
				first = bytes.Clone(out)
			}
			onDisk, err := os.ReadFile(filepath.Join(root, goal.Path))
			if err != nil || string(onDisk) != src {
				t.Fatal("planning modified the original file")
			}
			if _, err := os.Stat(filepath.Join(root, p.TestPath)); !os.IsNotExist(err) {
				t.Fatal("planning wrote into the checkout")
			}
		})
	}
}

func TestGenerateRejectsInvalidPrograms(t *testing.T) {
	root, c, r, goal := digestGoal(t, digestModule)
	goal.RequireModel = true
	plans, err := repair.Generate(root, c, &r, nil, []repair.Goal{goal})
	if err != nil || len(plans) != 1 {
		t.Fatal("missing model-gated candidate", err, r.Gaps)
	}
	p := plans[0]
	before := repair.Digest(p.Files)
	for _, program := range []string{
		"", "SHA256|HEX", "VIEW|SHA384|HEX", "VIEW|SHA256|BASE64", "VIEW|COPY|COPY|SHA256|HEX",
		"VIEW|SHA256|HEX|COPY", "VIEW|COPY|SHA256|HEX\nalert(1)", "VIEW|SHA256|HEX' + injected",
	} {
		if _, err := p.WithProgram(program); err == nil {
			t.Errorf("accepted a program outside the approved contract %q", program)
		}
	}
	if _, err := (repair.Candidate{}).WithProgram("VIEW|SHA256|HEX"); err == nil {
		t.Error("unrelated candidate accepted a synthesis program")
	}
	if repair.Digest(p.Files) != before {
		t.Error("rejected program modified candidate files")
	}
}

func TestGenerateScopeAndCollisions(t *testing.T) {
	root, c, r, goal := digestGoal(t, digestModule)
	plans, err := repair.Generate(root, c, &r, nil, []repair.Goal{goal})
	if err != nil || len(plans) != 1 {
		t.Fatal("missing candidate", err, r.Gaps)
	}
	testPath := plans[0].TestPath
	for _, name := range []string{goal.Path, testPath} {
		excluded := c
		excluded.Scope.Exclude = []string{name}
		plans, err := repair.Generate(root, excluded, &r, nil, []repair.Goal{goal})
		if err != nil || len(plans) != 0 {
			t.Errorf("ignored scope for %s: %v", name, err)
		}
		existing := []repair.Candidate{{Finding: inventory.Finding{Path: name}, Files: map[string][]byte{name: []byte("already reviewed")}}}
		before := repair.Digest(existing)
		got, err := repair.Generate(root, c, &r, existing, []repair.Goal{goal})
		if err != nil || repair.Digest(got) != before || repair.Digest(existing) != before {
			t.Errorf("conflict with %s overwrote existing repair: %v", name, err)
		}
	}
	const sentinel = "existing tests"
	if err := os.WriteFile(filepath.Join(root, testPath), []byte(sentinel), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := repair.Generate(root, c, &r, nil, []repair.Goal{goal}); err != nil || len(got) != 0 {
		t.Fatal("planned to replace an existing test", err)
	}
	if onDisk, err := os.ReadFile(filepath.Join(root, testPath)); err != nil || string(onDisk) != sentinel {
		t.Fatal("changed existing tests")
	}
}

func TestGenerateRejectsUnsupportedTargets(t *testing.T) {
	for name, mutate := range map[string]func(*config.Config, *repair.Goal){
		"stale digest":          func(_ *config.Config, g *repair.Goal) { g.SHA = strings.Repeat("a", 64) },
		"wrong export":          func(_ *config.Config, g *repair.Goal) { g.Export = "other" },
		"unsafe export":         func(_ *config.Config, g *repair.Goal) { g.Export = "digest() {} //" },
		"unsupported algorithm": func(_ *config.Config, g *repair.Goal) { g.Algorithm = "arbitrary" },
		"unsupported encoding":  func(_ *config.Config, g *repair.Goal) { g.Encoding = "utf8" },
		"traversal":             func(_ *config.Config, g *repair.Goal) { g.Path = "../digest.mjs" },
		"browser":               func(c *config.Config, _ *repair.Goal) { c.Validation.JavaScript = "browser" },
	} {
		t.Run(name, func(t *testing.T) {
			root, c, r, goal := digestGoal(t, digestModule)
			mutate(&c, &goal)
			if plans, _ := repair.Generate(root, c, &r, nil, []repair.Goal{goal}); len(plans) > 0 {
				t.Fatal("unexpected repair on unsupported goal")
			}
		})
	}
	for name, src := range map[string]string{
		"async":               strings.Replace(digestModule, "export function", "export async function", 1),
		"extra param":         strings.Replace(digestModule, "digest(data)", "digest(data, extra)", 1),
		"destructured":        strings.Replace(digestModule, "digest(data)", "digest({data})", 1),
		"second export":       digestModule + "export function untouched() { return 1 }\n",
		"side effects":        strings.Replace(digestModule, "return", "audit(data); return", 1),
		"local provider":      strings.Replace(digestModule, "node:crypto", "./crypto.mjs", 1),
		"different algorithm": strings.Replace(digestModule, "sha256", "sha512", 1),
		"different encoding":  strings.Replace(digestModule, "hex", "base64", 1),
	} {
		t.Run(name, func(t *testing.T) {
			root, c, r, goal := digestGoal(t, src)
			if got, _ := repair.Generate(root, c, &r, nil, []repair.Goal{goal}); len(got) > 0 {
				t.Fatal("unsafe source selected for whole-file generation")
			}
		})
	}
}
