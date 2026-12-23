package repair

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/impact"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/sourcepatch"
	"github.com/bufoverflow/ciphermend/internal/worker"
	js "github.com/grafana/sobek/ast"
	"github.com/grafana/sobek/parser"
)

// Goal authorizes one interface on a reviewed revision. It carries no
// replacement, test code, executable tools, provider input or model prompt.
type Goal struct {
	Kind         string `json:"kind,omitempty"`
	Path         string `json:"path"`
	SHA          string `json:"original_sha256"`
	Export       string `json:"export"`
	Algorithm    string `json:"algorithm"`
	Encoding     string `json:"encoding"`
	RequireModel bool   `json:"require_model,omitempty"`
}

const (
	maxGoals       = 16
	maxDigestBytes = 16 << 10
)

var identifier = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]{0,79}$`)
var invalidGoal = errors.New("invalid generation contract")
var goTagExport = regexp.MustCompile(`^[A-Z][a-zA-Z0-9_]{0,79}$`)
var goTagPath = regexp.MustCompile(`^([A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+\.go$`)

// GoTag covers both the typed raw-tag operation and a model-authored Go body.
func (g *Goal) GoTag() bool {
	return g != nil && (g.Kind == "go-raw-tag" || g.Kind == GoSourcePatch)
}

func (g *Goal) PythonSource() bool {
	return g != nil && g.Kind == PythonSourcePatch
}

func (g *Goal) TypeScriptSource() bool {
	return g != nil && g.Kind == TSSourcePatch
}

func (g *Goal) TSLanguage() string {
	if !g.TypeScriptSource() {
		return ""
	}
	if path.Ext(g.Path) == ".tsx" {
		return "TSX"
	}
	return "TypeScript"
}

func (g Goal) valid() bool {
	_, err := hex.DecodeString(g.SHA)
	if g.GoTag() {
		return (g.Kind != GoSourcePatch || g.RequireModel) && err == nil && len(g.SHA) == 64 &&
			g.Algorithm == "hmac-sha256" && g.Encoding == "raw" &&
			goTagExport.MatchString(g.Export) && g.Export != tagRegression &&
			len(g.Path) <= 512 && goTagPath.MatchString(g.Path) && !strings.HasSuffix(g.Path, "_test.go")
	}
	if g.PythonSource() {
		return g.RequireModel && err == nil && len(g.SHA) == 64 && len(g.Path) <= 512 && worker.ValidPythonSourcePath(g.Path) &&
			sourcepatch.ValidPythonIdentifier(g.Export) && g.Encoding == "hex" &&
			(g.Algorithm == "sha256" || g.Algorithm == "sha384" || g.Algorithm == "sha512")
	}
	if g.TypeScriptSource() {
		return g.RequireModel && err == nil && len(g.SHA) == 64 && len(g.Path) <= 512 &&
			worker.ValidJSSourcePath(g.Path) && (path.Ext(g.Path) == ".ts" || path.Ext(g.Path) == ".tsx") &&
			identifier.MatchString(g.Export) && (g.Algorithm == "sha256" || g.Algorithm == "sha384" || g.Algorithm == "sha512") &&
			g.Encoding == "hex"
	}
	if g.Kind == JSSourcePatch {
		if !g.RequireModel {
			return false
		}
	} else if g.Kind != "" && g.Kind != "digest-patch" {
		return false
	}
	return err == nil && len(g.SHA) == 64 && worker.ValidJSSourcePath(g.Path) && path.Ext(g.Path) == ".mjs" &&
		identifier.MatchString(g.Export) && (g.Algorithm == "sha256" || g.Algorithm == "sha384" || g.Algorithm == "sha512") &&
		(g.Encoding == "hex" || g.Encoding == "base64" || g.Encoding == "base64url")
}

func (g Goal) Metadata() map[string]string {
	if g.GoTag() {
		return map[string]string{"task": g.Kind, "algorithm": g.Algorithm, "encoding": g.Encoding, "input": "bytes"}
	}
	return map[string]string{"task": "digest-patch", "input": "uint8array", "algorithm": g.Algorithm, "encoding": g.Encoding}
}

func LoadGoals(b []byte) ([]Goal, error) {
	if len(b) > 65536 {
		return nil, invalidGoal
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var goals []Goal
	if d.Decode(&goals) != nil || len(goals) == 0 || len(goals) > maxGoals || d.Decode(new(any)) != io.EOF {
		return nil, invalidGoal
	}
	seen := map[string]bool{}
	for _, g := range goals {
		if !g.valid() || seen[g.Path] {
			return nil, invalidGoal
		}
		seen[g.Path] = true
	}
	return goals, nil
}

type digestSite struct {
	prefix, suffix, param, constructor string
	expression                         string
}

// Only a single, pure digest return can be replaced. Do not erase checks,
// conditionals, variable declarations, side effects or a different algorithm.
func locateDigest(src []byte, g Goal) (site *digestSite) {
	defer func() {
		if recover() != nil {
			site = nil
		}
	}()
	if len(src) > maxDigestBytes {
		return nil
	}
	p, err := parser.ParseFile(nil, "", src, 0, parser.IsModule, parser.WithDisableSourceMaps)
	if err != nil || len(p.Body) < 2 || (g.Kind != JSSourcePatch && len(p.Body) != 2) {
		return nil
	}
	imp, ok := p.Body[0].(*js.ImportDeclaration)
	if !ok || imp.FromClause == nil || imp.FromClause.ModuleSpecifier.String() != "node:crypto" || imp.ImportClause == nil {
		return nil
	}
	clause := imp.ImportClause
	if clause.ImportedDefaultBinding != nil || clause.NamedImports == nil || len(clause.NamedImports.ImportsList) != 1 {
		return nil
	}
	spec := clause.NamedImports.ImportsList[0]
	if spec.IdentifierName.String() != "createHash" {
		return nil
	}
	ctor := spec.Alias.String()
	if ctor == "" {
		ctor = "createHash"
	}
	target := p.Body[1]
	if g.Kind == JSSourcePatch {
		target = sourceTarget(p.Body[1:], ctor, g.Export)
	}
	exp, ok := target.(*js.ExportDeclaration)
	if !ok || exp.IsDefault || exp.HoistableDeclaration == nil || exp.HoistableDeclaration.FunctionDeclaration == nil {
		return nil
	}
	fn := exp.HoistableDeclaration.FunctionDeclaration.Function
	if fn == nil || fn.Async || fn.Generator || fn.Name == nil || fn.Name.Name.String() != g.Export || len(fn.Body.List) != 1 ||
		fn.ParameterList.Rest != nil || len(fn.ParameterList.List) != 1 || fn.ParameterList.List[0].Initializer != nil {
		return nil
	}
	arg, ok := fn.ParameterList.List[0].Target.(*js.Identifier)
	if !ok {
		return nil
	}
	param := arg.Name.String()
	if !identifier.MatchString(ctor) || !identifier.MatchString(param) || param == ctor || ctor == "Uint8Array" || param == "Uint8Array" || g.Export == "Uint8Array" {
		return nil
	}
	ret, ok := fn.Body.List[0].(*js.ReturnStatement)
	if !ok || ret.Argument == nil {
		return nil
	}
	start, end := int(ret.Argument.Idx0())-1, int(ret.Argument.Idx1())-1
	if start < 0 || end <= start || end > len(src) {
		return nil
	}
	// Require a single expression and allow only the declared receiver and
	// input view or backing store. Preserve all bytes outside the expression.
	backing := regexp.QuoteMeta(param) + `\s*\.\s*buffer`
	window := `(?:` + backing + `|(new)\s+Uint8Array\s*\(\s*` + backing + `\s*\))`
	pat := `^` + regexp.QuoteMeta(ctor) + `\s*\(\s*['"]` + g.Algorithm + `['"]\s*\)\s*\.\s*update\s*\(\s*` +
		window + `\s*\)\s*\.\s*digest\s*\(\s*['"]` + g.Encoding + `['"]\s*\)$`
	match := regexp.MustCompile(pat).FindSubmatchIndex(src[start:end])
	if match == nil {
		return nil
	}
	site = &digestSite{prefix: string(src[:start]), suffix: string(src[end:]), param: param, constructor: ctor}
	if g.Kind == JSSourcePatch {
		// Replace the return statement alone. Preserve surrounding comments,
		// module helpers, imports, the function signature and the closing brace.
		left, right := int(ret.Return)-1, int(fn.Body.RightBrace)-1
		if left < 0 || left >= start || right < end || right >= len(src) ||
			!returnPrefix.Match(src[left:start]) || !returnSuffix.Match(src[end:right]) {
			return nil
		}
		window := param + ".buffer"
		if match[2] >= 0 {
			window = "new Uint8Array(" + window + ")"
		}
		site.expression = fmt.Sprintf("%s('%s').update(%s).digest('%s')", ctor, g.Algorithm, window, g.Encoding)
		site.prefix = string(src[:left])
		if i := bytes.IndexByte(src[end:right], ';'); i >= 0 {
			end += i + 1
		}
		site.suffix = string(src[end:])
	}
	return site
}

// The oracle runs in Go. Expected values cannot be supplied by the planner.
func (g Goal) oracle(data []byte) string {
	var sum []byte
	switch g.Algorithm {
	case "sha256":
		h := sha256.Sum256(data)
		sum = h[:]
	case "sha384":
		h := sha512.Sum384(data)
		sum = h[:]
	case "sha512":
		h := sha512.Sum512(data)
		sum = h[:]
	}
	switch g.Encoding {
	case "hex":
		return hex.EncodeToString(sum)
	case "base64":
		return base64.StdEncoding.EncodeToString(sum)
	default:
		return base64.RawURLEncoding.EncodeToString(sum)
	}
}

func (p Candidate) WithProgram(program string) (Candidate, error) {
	g, s := p.Goal, p.site
	if g != nil && g.Kind == "go-raw-tag" {
		if !g.valid() || p.Finding.Scope != "core-library" || program != "RAW|HMAC-SHA256" || len(p.Files[g.Path]) == 0 || len(p.Files) != 2 || p.Regression != "TestCiphermendRawTag" {
			return Candidate{}, invalidGoal
		}
		return p, nil
	}
	if g == nil || s == nil || !g.valid() || p.SourcePatch() {
		return Candidate{}, invalidGoal
	}
	end := strings.ToUpper(g.Algorithm + "|" + g.Encoding)
	p.copyView = false
	value := s.param
	switch program {
	case "VIEW|" + end:
	case "VIEW|COPY|" + end:
		p.copyView = true
		value = "new Uint8Array(" + value + ")"
	default:
		return Candidate{}, errors.New("program outside approved digest contract")
	}
	expr := fmt.Sprintf("%s('%s').update(%s).digest('%s')", s.constructor, g.Algorithm, value, g.Encoding)
	p.Files = p.digestFiles(s.prefix + expr + s.suffix)
	return p, nil
}

func (p Candidate) digestFiles(source string) map[string][]byte {
	g := p.Goal
	var test strings.Builder
	fmt.Fprintf(&test, "import { %s as subject } from './%s'\n\nexport function TestDigestContract() {\n", g.Export, path.Base(g.Path))
	for _, v := range [][]byte{{}, []byte("abc"), {0, 255, 128, 1}} {
		input, _ := json.Marshal(toNumbers(v))
		fmt.Fprintf(&test, "  if (subject(new Uint8Array([1, ...%s, 2]).subarray(1, %d)) !== '%s') return false\n", input, len(v)+1, g.oracle(v))
	}
	test.WriteString("  return true\n}\n")
	return map[string][]byte{g.Path: []byte(source), p.TestPath: []byte(test.String())}
}

func toNumbers(data []byte) []int {
	values := make([]int, len(data))
	for i, v := range data {
		values[i] = int(v)
	}
	return values
}

// Inspect regular files without following symlinks or reading past the
// source budget. The opened handle must still identify the inspected file.
func boundedSource(root *os.Root, name string, limit int64) ([]byte, bool) {
	fi, err := root.Lstat(name)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, false
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(fi, opened) {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, fi.Size()+1))
	return data, err == nil && int64(len(data)) == fi.Size()
}

// The generated test uses an extensionless import for compatibility with
// strict tsc settings. Reject ambiguous candidates before sending metadata.
func uniqueTSModule(dir *os.Root, name string) bool {
	for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
		info, err := dir.Lstat(parent)
		if err != nil || !info.IsDir() {
			return false
		}
	}
	stem := strings.TrimSuffix(name, path.Ext(name))
	for _, ext := range []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".json", ".d.ts", ""} {
		if stem+ext == name {
			continue
		}
		if _, err := dir.Lstat(stem + ext); !errors.Is(err, os.ErrNotExist) {
			return false
		}
	}
	return true
}

func digestTestPath(name string) string {
	return strings.TrimSuffix(name, ".mjs") + ".ciphermend.mjs"
}

func digestID(name string) string {
	return "generated-" + Hash([]byte(name))[:24]
}

// Generate derives an edit from a typed goal, then relies on the isolated
// worker to disprove the baseline and verify the candidate before publication.
func Generate(root string, c config.Config, r *inventory.Report, existing []Candidate, goals []Goal) ([]Candidate, error) {
	if len(goals) == 0 {
		return existing, nil
	}
	if len(goals) > maxGoals {
		return nil, invalidGoal
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	used := map[string]bool{}
	for _, p := range existing {
		if p.SourcePatch() {
			used[p.Goal.Path] = true
			if p.Goal.GoTag() {
				used[tagTestPath(p.Goal.Path)] = true
			} else {
				used[p.TestPath] = true
			}
		}
		for f := range p.Files {
			used[f] = true
		}
	}
	var hints *impact.Report
	for _, g := range goals {
		if !g.valid() {
			return nil, invalidGoal
		}
		if g.GoTag() {
			if requiresBinding(r, g.Path) {
				continue
			}
			candidate, err := generateGoTag(dir, g, c, r, used)
			if err != nil {
				return nil, err
			}
			if candidate != nil {
				candidate.limits = c.Validation.Limits
				// Source goals have no files yet. Reserve both paths anyway.
				used[g.Path], used[tagTestPath(g.Path)] = true, true
				existing = append(existing, *candidate)
				r.Findings = append(r.Findings, candidate.Finding)
			}
			continue
		}
		test := digestTestPath(g.Path)
		if g.PythonSource() {
			test = pythonTestPath(g.Path)
		} else if g.TypeScriptSource() {
			test = tsTestPath(g.Path)
		} else if c.Validation.JavaScript != "node" {
			continue
		}
		if requiresBinding(r, g.Path) || !c.Includes(g.Path) || !c.Includes(test) || used[g.Path] || used[test] || test == "" || (!g.PythonSource() && !worker.ValidJSTestPath(test)) {
			continue
		}
		if _, err := dir.Lstat(test); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		data, ok := boundedSource(dir, g.Path, maxDigestBytes)
		if !ok || Hash(data) != g.SHA {
			continue
		}
		var site *digestSite
		var ts *tsSite
		var py *pySite
		if g.PythonSource() {
			if !uniquePythonModule(dir, g.Path) {
				r.Gaps = append(r.Gaps, "Ambiguous Python module path in "+g.Path)
				continue
			}
			py = locatePython(data, g)
		} else if g.TypeScriptSource() {
			if !uniqueTSModule(dir, g.Path) {
				r.Gaps = append(r.Gaps, "Ambiguous TypeScript module path in "+g.Path)
				continue
			}
			ts = locateTS(data, g)
		} else {
			site = locateDigest(data, g)
		}
		if ts == nil && site == nil && py == nil {
			r.Gaps = append(r.Gaps, "Digest contract has an unsupported source shape in "+g.Path)
			continue
		}
		if hints == nil {
			scan, err := impact.Scan(root, c.Includes)
			if err != nil {
				return nil, err
			}
			v := scan.Assess(0, 0, 0)
			hints = &v
		}
		f := inventory.Finding{ID: digestID(g.Path), RuleID: "digest-contract", Mechanism: "generated-repair", Scope: "integration", Path: g.Path,
			Title: "Respect the byte range in " + g.Export, Description: "Preserve the declared " + g.Algorithm + " digest and " + g.Encoding + " encoding for Uint8Array views.",
			Evidence: "Compare three bounded views against independently computed standard-library digests, including an empty view."}
		if py != nil {
			f.Description = "Preserve the declared " + g.Algorithm + " digest and hex encoding for contiguous byte memoryviews."
		}
		p := Candidate{limits: c.Validation.Limits, Goal: &g, site: site, Finding: f, Runtime: "node", TypeScript: r.Coverage.TypeScript > 0, Regression: "TestDigestContract", TestPath: test, Impact: *hints,
			Compatibility: "Whole-buffer digests remain stable. Recompute cached digests of partial views.", Recovery: "Restore the earlier reader and affected cache entries together."}
		if py != nil {
			p.pySite, p.TypeScript, p.Runtime = py, false, "python"
		} else if ts != nil {
			p.tsSite, p.TypeScript, p.Runtime = ts, true, "both"
		} else if g.Kind != JSSourcePatch {
			p, err = p.WithProgram("VIEW|" + strings.ToUpper(g.Algorithm+"|"+g.Encoding))
			if err != nil {
				return nil, err
			}
			if bytes.Equal(p.Files[g.Path], data) {
				continue
			}
		}
		existing = append(existing, p)
		r.Findings = append(r.Findings, f)
		used[g.Path], used[test] = true, true
	}
	return existing, nil
}
