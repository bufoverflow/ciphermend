package worker

import (
	"context"
	_ "embed"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"
)

var tsCompiler = regexp.MustCompile(`^typescript[0-9]+\.[0-9]+\.[0-9]+\+esbuild[0-9]+\.[0-9]+\.[0-9]+$`)

// IsTypeScript reports executable TypeScript source, excluding declarations.
func IsTypeScript(name string) bool {
	ext := path.Ext(name)
	switch ext {
	case ".ts", ".tsx", ".mts", ".cts":
		return !strings.HasSuffix(strings.TrimSuffix(name, ext), ".d")
	}
	return false
}

//go:embed typecheck.cjs
var typeCheck string

var tsMeasureScript = jsMeasureStart + "\ncompiler=$(node --input-type=commonjs - \"$1\" <<'CIPHERMEND_TSC'\n" + typeCheck + "\nCIPHERMEND_TSC\n)\n" + jsMeasureEnd

// Type-check the project and explicitly include every typed repair and test
// module, even when the project's tsconfig excludes its tests directory.
func measureTypeScript(ctx context.Context, j Job, plan jsPlan, run executor, r *Result, before, after []byte) error {
	checks := struct {
		Node         bool     `json:"node"`
		Files        []string `json:"files"`
		DigestSource string   `json:"digestSource,omitempty"`
		TestPath     string   `json:"testPath,omitempty"`
	}{Node: j.Runtime != "browser", Files: []string{}, DigestSource: plan.DigestSource, TestPath: j.TestPath}
	for _, name := range plan.Modules {
		if IsTypeScript(name) {
			checks.Files = append(checks.Files, name)
		}
	}
	for name := range j.Files {
		if name != j.TestPath && IsTypeScript(name) {
			checks.Files = append(checks.Files, name)
		}
	}
	slices.Sort(checks.Files)
	data, err := json.Marshal(checks)
	if err != nil || len(data) > 120<<10 {
		return errContract
	}
	return measure(ctx, j, run, r, before, after, tsMeasureScript, string(data))
}
