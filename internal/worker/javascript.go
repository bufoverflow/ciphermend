package worker

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

var (
	npmName         = regexp.MustCompile(`^(?:@[A-Za-z0-9][A-Za-z0-9._-]*/)?[A-Za-z0-9][A-Za-z0-9._-]*$`)
	jsPath          = regexp.MustCompile(`^[A-Za-z0-9_@-][A-Za-z0-9_@./-]*\.(mjs|cjs|js|ts|tsx|cts|mts)$`)
	integrityPin    = regexp.MustCompile(`^sha512-[A-Za-z0-9+/]{86}==$`)
	nodeVersion     = regexp.MustCompile(`^node[0-9]+\.[0-9]+\.[0-9]+$`)
	chromiumVersion = regexp.MustCompile(`^chromium[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$`)
)

func jsRuntimes(runtime string) []string {
	switch runtime {
	case "both":
		return []string{"node", "browser"}
	case "node", "browser":
		return []string{runtime}
	default:
		return nil
	}
}

func validJSToolchain(runtime, toolchain string) bool {
	node, browser, hasBrowser := strings.Cut(toolchain, "+")
	if !nodeVersion.MatchString(node) {
		return false
	}
	if runtime == "node" {
		return !hasBrowser
	}
	return (runtime == "browser" || runtime == "both") && hasBrowser && chromiumVersion.MatchString(browser)
}

func ordinaryTestModule(name string) bool {
	ext := path.Ext(name)
	return (IsTypeScript(name) || ext == ".js" || ext == ".mjs") && strings.HasSuffix(strings.TrimSuffix(name, ext), ".test")
}

func regressionModule(name string) bool {
	ext := path.Ext(name)
	return (ext == ".mjs" || IsTypeScript(name)) && strings.HasSuffix(strings.TrimSuffix(name, ext), ".ciphermend")
}

func validJSPath(name string) bool {
	return jsPath.MatchString(name) && safeName(name) && !strings.Contains(name, "/.") &&
		!strings.Contains("/"+name+"/", "/node_modules/")
}

// ValidJSSourcePath is shared by the recipe loader and the worker. A repair
// cannot change the test suite, declarations or package configuration.
func ValidJSSourcePath(name string) bool {
	if !validJSPath(name) {
		return false
	}
	ext := path.Ext(name)
	stem := strings.TrimSuffix(name, ext)
	return (IsTypeScript(name) || ext == ".js" || ext == ".mjs" || ext == ".cjs") &&
		!strings.HasSuffix(stem, ".test") && !strings.HasSuffix(stem, ".spec") && !strings.HasSuffix(stem, ".ciphermend")
}

// ValidJSTestPath restricts new tests to dedicated named regression modules.
func ValidJSTestPath(name string) bool {
	return regressionModule(name) && validJSPath(name)
}

func (j Job) validJS() bool {
	if j.Runtime != "node" && j.Runtime != "browser" && j.Runtime != "both" || len(j.Files) != 2 {
		return false
	}
	for name, data := range j.Files {
		if !safeName(name) || len(data) == 0 || len(data) > 1<<20 {
			return false
		}
	}
	if j.Module != "" {
		return j.Regression == "" && j.TestPath == "" && npmName.MatchString(j.Module) &&
			j.From != j.Version && versionPattern.MatchString("v"+j.From) && versionPattern.MatchString("v"+j.Version) &&
			j.Files["package.json"] != nil && j.Files["package-lock.json"] != nil
	}
	if j.From != "" || j.Version != "" || !regressionPattern.MatchString(j.Regression) || !ValidJSTestPath(j.TestPath) || j.Files[j.TestPath] == nil {
		return false
	}
	for name := range j.Files {
		if name != j.TestPath && !ValidJSSourcePath(name) || IsTypeScript(name) && !j.TypeScript {
			return false
		}
	}
	return true
}

type jsPlan struct {
	Modules      []string `json:"modules"`
	Path         string   `json:"path"`
	Regression   string   `json:"regression"`
	Runtime      string   `json:"runtime"`
	TypeScript   bool     `json:"typescript,omitempty"`
	DigestSource string   `json:"digestSource,omitempty"`
	script       string
}

// npm ci is limited to an offline, integrity-pinned registry graph. Local
// files, Git URLs, workspaces and repository npm configuration are unsupported.
func javascriptPlan(s snapshot, j Job, version string) (jsPlan, error) {
	plan := jsPlan{Modules: []string{}, Path: j.TestPath, Regression: j.Regression, TypeScript: j.TypeScript}
	if j.DigestBench != nil && j.Runtime == "both" {
		for file := range j.Files {
			if file != j.TestPath {
				plan.DigestSource = file
			}
		}
	}
	var pkg struct {
		Scripts                                                               map[string]string
		Dependencies, DevDependencies, OptionalDependencies, PeerDependencies map[string]string
		Workspaces                                                            json.RawMessage
	}
	if manifest, ok := s["package.json"]; ok {
		if json.Unmarshal(manifest, &pkg) != nil || pkg.Workspaces != nil {
			return plan, errSource
		}
		plan.script = pkg.Scripts["test"]
		if _, ok := pkg.Scripts["test"]; ok && strings.TrimSpace(plan.script) == "" {
			return plan, errSource
		}
	}
	if data, ok := s["package-lock.json"]; ok {
		var lock struct {
			LockfileVersion int
			Packages        map[string]struct {
				Version, Resolved, Integrity string
				Link                         bool
			}
		}
		if len(s["package.json"]) == 0 || json.Unmarshal(data, &lock) != nil || (lock.LockfileVersion != 2 && lock.LockfileVersion != 3) || len(lock.Packages) == 0 {
			return plan, errSource
		}
		for name, p := range lock.Packages {
			if name == "" {
				continue
			}
			if !safeName(name) || !strings.HasPrefix(name, "node_modules/") || p.Link ||
				!strings.HasPrefix(p.Resolved, "https://registry.npmjs.org/") || !integrityPin.MatchString(p.Integrity) {
				return plan, errSource
			}
		}
		if j.Module != "" && (lock.Packages["node_modules/"+j.Module].Version != version || (pkg.Dependencies[j.Module] == "" && pkg.DevDependencies[j.Module] == "")) {
			return plan, errContract
		}
	} else if j.Module != "" || len(pkg.Dependencies)+len(pkg.DevDependencies)+len(pkg.OptionalDependencies)+len(pkg.PeerDependencies) > 0 {
		return plan, errSource
	}
	for name := range s {
		switch path.Base(name) {
		case ".npmrc", "npm-shrinkwrap.json":
			return plan, errSource
		}
		if strings.Contains("/"+name+"/", "/node_modules/") || strings.HasSuffix(name, "/package.json") || strings.HasSuffix(name, "/package-lock.json") {
			return plan, errSource
		}
		if name == j.TestPath || regressionModule(name) || plan.script == "" && ordinaryTestModule(name) {
			if !validJSPath(name) || IsTypeScript(name) && !j.TypeScript || len(plan.Modules) >= 100 {
				return plan, errSource
			}
			plan.Modules = append(plan.Modules, name)
		}
	}
	if len(plan.Modules) == 0 && (plan.script == "" || j.Runtime != "node") {
		return plan, errors.New("missing JavaScript test modules")
	}
	slices.Sort(plan.Modules)
	// Check the independent oracle before loading unrelated test modules.
	if plan.DigestSource != "" {
		i := slices.Index(plan.Modules, j.TestPath)
		if i < 0 {
			return plan, errContract
		}
		copy(plan.Modules[1:i+1], plan.Modules[:i])
		plan.Modules[0] = j.TestPath
	}
	return plan, nil
}

const jsSetup = sandboxSetup + `
node -e 'if (process.platform!=="linux" || process.arch!=="x64" || !globalThis.crypto?.subtle) process.exit(1)' || exit 125
export npm_config_cache=/tmp/npm-cache npm_config_offline=true npm_config_ignore_scripts=true
export npm_config_audit=false npm_config_fund=false npm_config_update_notifier=false
`

const jsInstall = `
if [ -f package-lock.json ]; then
  cp -R /opt/npm-cache /tmp/npm-cache
  chmod -R u+w /tmp/npm-cache
  npm ci --offline --ignore-scripts --include=dev >/dev/null
fi
`

const jsResolveScript = jsSetup + jsInstall + `
node --input-type=commonjs -e '
const pkg = JSON.parse(require("node:fs").readFileSync("node_modules/"+process.argv[1]+"/package.json","utf8"));
process.stdout.write(pkg.name + " " + pkg.version);
' "$1"
`

const npmTestScript = jsSetup + jsInstall + `
exec npm --offline --ignore-scripts test > /dev/null
`

//go:embed harness.cjs
var jsHarness string

// The supervisor supplies the harness over stdin, never through a file in
// the repository. The only argument contains selected paths and the test name.
var jsTestScript = jsSetup + jsInstall + "\nnode --input-type=commonjs - \"$1\" <<'CIPHERMEND_HARNESS'\n" + jsHarness + "\nCIPHERMEND_HARNESS\n"

const jsMeasureStart = jsSetup + `
start=$(date +%s%N)
` + jsInstall + `
find . -name node_modules -prune -o -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.cjs' \) -print0 > /tmp/sources
xargs -0 -r -n1 node --check </tmp/sources >/dev/null
`

const jsMeasureEnd = `
end=$(date +%s%N)
peak=$(cat /sys/fs/cgroup/memory.peak)
cpu=$(awk '$1=="usage_usec"{print $2}' /sys/fs/cgroup/cpu.stat)
size=$(du -sb . | cut -f1)
printf 'node%s%s %d %s %s %s\n' "$(node -p process.versions.node)" "${compiler:-}" "$((end-start))" "$cpu" "$peak" "$size"
`

const jsMeasureScript = jsMeasureStart + jsMeasureEnd

func validateJS(ctx context.Context, base, candidate snapshot, j Job, run executor, r *Result) error {
	before, err := base.encode()
	if err != nil {
		return err
	}
	after, err := candidate.encode()
	if err != nil {
		return err
	}
	plan, err := javascriptPlan(base, j, j.From)
	if err != nil {
		return err
	}
	next, err := javascriptPlan(candidate, j, j.Version)
	if err != nil || plan.script != next.script || !slices.Equal(plan.Modules, next.Modules) {
		return errContract
	}
	if j.Module != "" {
		for _, target := range []struct {
			archive []byte
			version string
		}{{before, j.From}, {after, j.Version}} {
			out, code, err := run(ctx, j.Image, target.archive, jsResolveScript, j.Module)
			if err != nil {
				return err
			}
			if code != 0 || !bytes.Equal(out, []byte(j.Module+" "+target.version)) {
				return errors.New("offline npm resolution failed")
			}
		}
		r.Resolved = true
	}
	type jsReport struct {
		Runtime, Toolchain, Regression string
		Count                          int
	}
	runtimes := jsRuntimes(j.Runtime)
	baselines := make([]jsReport, len(runtimes))
	for i, archive := range [][]byte{before, after} {
		side := []string{"baseline", "candidate"}[i]
		if plan.script != "" {
			_, code, err := run(ctx, j.Image, archive, npmTestScript)
			if err != nil {
				return err
			}
			if code != 0 {
				return fmt.Errorf("%s npm test failed", side)
			}
		}
		for index, runtime := range runtimes {
			plan.Runtime = runtime
			data, err := json.Marshal(plan)
			if err != nil || len(data) > 120<<10 {
				return errContract
			}
			out, code, err := run(ctx, j.Image, archive, jsTestScript, string(data))
			if err != nil {
				return err
			}
			var report jsReport
			expected := ""
			if j.Regression != "" {
				expected = []string{"fail", "pass"}[i]
			}
			if code != 0 || json.Unmarshal(out, &report) != nil || report.Runtime != runtime || !validJSToolchain(runtime, report.Toolchain) ||
				report.Regression != expected || report.Count < len(plan.Modules) {
				return fmt.Errorf("%s %s test expectations unmet", side, runtime)
			}
			if i == 0 {
				if r.Toolchain != "" && !strings.HasPrefix(report.Toolchain, r.Toolchain+"+") {
					return errMeasurement
				}
				baselines[index] = report
				r.Toolchain = report.Toolchain
			} else if report.Toolchain != baselines[index].Toolchain || report.Count != baselines[index].Count {
				return errMeasurement
			} else {
				// Record only environments that met expectations on both inputs.
				r.Runtimes = append(r.Runtimes, report.Runtime)
			}
		}
	}
	if j.TypeScript {
		return measureTypeScript(ctx, j, plan, run, r, before, after)
	}
	return measure(ctx, j, run, r, before, after, jsMeasureScript)
}
