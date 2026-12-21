package repair_test

import (
	"bytes"
	"maps"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func TestSourcePatchPreservesModuleAndOracle(t *testing.T) {
	const prefix = "import { createHash as myUint8ArrayDigest } from 'node:crypto'\n" +
		"// Repository comment: do not forward.\nfunction helper() { return 'private' }\n" +
		"export function digest(payload) {\n  "
	const suffix = "\n}\nexport function other() { return helper() }\n"
	const expression = "myUint8ArrayDigest('sha256').update(payload.buffer).digest('hex')"
	root, c, r, g := digestGoal(t, prefix+"return "+expression+";"+suffix)
	g.Kind = repair.JSSourcePatch
	if _, err := repair.Generate(root, c, &r, nil, []repair.Goal{g}); err == nil {
		t.Fatal("source generation must require explicit model authorization")
	}
	g.RequireModel = true
	plans, err := repair.Generate(root, c, &r, nil, []repair.Goal{g})
	if err != nil || len(plans) != 1 || plans[0].Files != nil {
		t.Fatal("expected unfilled source plan", err)
	}
	p := plans[0]
	want := map[string]string{"task": g.Kind, "input": "uint8array", "algorithm": "sha256", "encoding": "hex",
		"param": "payload", "factory": "myUint8ArrayDigest", "expression": expression}
	if !maps.Equal(p.ModelMetadata(), want) {
		t.Fatal("incorrect or excessive model metadata")
	}
	if _, err := p.WithProgram("VIEW|SHA256|HEX"); err == nil {
		t.Fatal("unexpected typed fallback")
	}
	const body = "const region = new Uint8Array(payload.buffer, payload.byteOffset, payload.byteLength);\nconst h = myUint8ArrayDigest('sha256');\nh.update(region);\nreturn h.digest('hex');"
	patched, summary, err := p.WithSource(body)
	if err != nil || summary != "VIEW|SHA256|HEX" || len(patched.Files) != 2 ||
		string(patched.Files[g.Path]) != prefix+strings.ReplaceAll(body, "\n", "\n  ")+suffix {
		t.Fatal("model statement bytes or module boundaries changed", err)
	}
	if _, _, err = patched.WithSource(body); err == nil {
		t.Fatal("edited an already filled proposal")
	}
	other, summary, err := p.WithSource("const bytes = new Uint8Array(payload); return myUint8ArrayDigest('sha256').update(bytes).digest('hex');")
	if err != nil || summary != "VIEW|COPY|SHA256|HEX" ||
		!bytes.Equal(other.Files[p.TestPath], patched.Files[p.TestPath]) || bytes.Equal(other.Files[g.Path], patched.Files[g.Path]) {
		t.Fatal("source influenced the independent oracle")
	}
	job := patched.Job(1, strings.Repeat("1", 40), "worker", c)
	job.Files[g.Path][0] ^= 1
	if job.Files[g.Path][0] == patched.Files[g.Path][0] || patched.Verified(job, worker.Result{}) {
		t.Fatal("worker mutation reached the approved source")
	}
	for _, bad := range []string{"DEFER", "VIEW|SHA256|HEX", "return " + expression, body + "\nprocess.exit(0);", strings.Replace(body, "byteLength", "length", 1)} {
		if _, _, err := p.WithSource(bad); err == nil {
			t.Error("unsafe source proposal accepted")
		}
	}
}

func TestSourcePatchScopeFailures(t *testing.T) {
	for name, src := range map[string]string{
		"ambient effect":    digestModule + "process.exit()",
		"shadowed view":     digestModule + "function Uint8Array(){}",
		"shadowed factory":  digestModule + "function createHash(){}",
		"ambiguous export":  digestModule + "export function digest(){}",
		"different module":  strings.Replace(digestModule, "node:crypto", "./local.mjs", 1),
		"nested expression": strings.Replace(digestModule, "return ", "return /*never disclose this*/ ", 1),
		"missing check":     strings.Replace(digestModule, "return ", "if (!data) throw 1; return ", 1),
		"wrong input":       strings.Replace(digestModule, "data.buffer", "data", 1),
		"dynamic receiver":  strings.Replace(digestModule, ".update", "['update']", 1),
		"oversized":         digestModule + "//" + strings.Repeat("x", 16384),
	} {
		t.Run(name, func(t *testing.T) {
			root, c, r, g := digestGoal(t, src)
			g.Kind, g.RequireModel = repair.JSSourcePatch, true
			plans, err := repair.Generate(root, c, &r, nil, []repair.Goal{g})
			if err != nil || len(plans) != 0 {
				t.Fatalf("unsupported shape generated %d candidates: %v", len(plans), err)
			}
		})
	}
}
