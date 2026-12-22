// Package repair turns applicable published updates and operator-reviewed
// conformance recipes into immutable validation jobs. Recipes never come from
// the checkout, model output, GitHub comments, or an untrusted pull request.
package repair

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/impact"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/migration"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type Recipe struct {
	Policy        *PolicyBinding       `json:"policy,omitempty"`
	ID            string               `json:"id"`
	Title         string               `json:"title"`
	Scope         string               `json:"scope"`
	Mechanism     string               `json:"mechanism"`
	Path          string               `json:"path"`
	SHA           string               `json:"original_sha256"`
	Replacement   string               `json:"replacement,omitempty"`
	Signature     *migration.Signature `json:"signature,omitempty"`
	TestPath      string               `json:"test_path"`
	Test          string               `json:"test,omitempty"`
	Regression    string               `json:"regression"`
	Runtime       string               `json:"runtime,omitempty"`
	Basis         string               `json:"basis"`
	Compatibility string               `json:"compatibility"`
	Recovery      string               `json:"recovery"`
	Residual      string               `json:"residual,omitempty"`
	RemoveWhen    string               `json:"remove_when,omitempty"`
	Private       bool                 `json:"private,omitempty"`
}
type Candidate struct {
	limits                              config.Limits
	Policy                              *inventory.Decision
	copyView                            bool
	sourceFilesDigest                   string
	Goal                                *Goal
	site                                *digestSite
	tagSite                             *goTagSite
	tsSite                              *tsSite
	pySite                              *pySite
	Signature                           *migration.Signature
	Impact                              impact.Report
	Finding                             inventory.Finding
	Related                             []inventory.Finding
	Files                               map[string][]byte
	Regression, Compatibility, Recovery string
	Runtime, TestPath                   string
	TypeScript                          bool
	Private                             bool
}

func Hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func Digest(v any) string {
	body, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return Hash(body)
}
func ID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

var regressionName = regexp.MustCompile(`^Test[A-Z0-9_][A-Za-z0-9_]*$`)

func validRecipePaths(r Recipe) bool {
	for _, p := range []string{r.Path, r.TestPath} {
		if !fs.ValidPath(p) || strings.HasPrefix(p, ".") || strings.ContainsAny(p, "\\\x00\n\r:") || strings.Contains(p, "/.") ||
			strings.Contains("/"+p+"/", "/node_modules/") || len(p) > 1024 {
			return false
		}
	}
	if r.Path == r.TestPath || !regressionName.MatchString(r.Regression) {
		return false
	}
	if path.Ext(r.Path) == ".go" {
		return r.Runtime == "" && !strings.HasSuffix(r.Path, "_test.go") && strings.HasSuffix(r.TestPath, "_test.go")
	}
	return worker.ValidJSSourcePath(r.Path) && worker.ValidJSTestPath(r.TestPath) &&
		(r.Runtime == "node" || r.Runtime == "browser" || r.Runtime == "both")
}

func Load(data []byte) ([]Recipe, error) {
	if len(data) > 4<<20 {
		return nil, errors.New("recipe bundle too large")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	var recipes []Recipe
	if err := d.Decode(&recipes); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("unexpected recipe data")
	}
	if err := validateRecipes(recipes); err != nil {
		return nil, err
	}
	return recipes, nil
}

func validateRecipes(recipes []Recipe) error {
	seen := map[string]bool{}
	for _, r := range recipes {
		if r.ID == "" || seen[r.ID] || r.Title == "" || !validRecipePaths(r) || len(r.SHA) != 64 || len(r.Replacement)+len(r.Test) > 1<<20 || r.Basis == "" || r.Compatibility == "" || r.Recovery == "" {
			return errors.New("incomplete or unsafe repair recipe")
		}
		if b := r.Policy; b != nil && (b.Advisory == "" || b.Replacement == "" || b.Occurrence == "" || r.Signature != nil || r.Private) {
			return errors.New("invalid public registry binding")
		}
		if r.Signature != nil || r.Mechanism == "signature-migration" {
			if r.Mechanism != "signature-migration" || r.Scope != "integration" || r.Signature == nil || !r.Signature.Valid() ||
				r.Runtime != "node" || path.Ext(r.Path) != ".mjs" || path.Ext(r.TestPath) != ".mjs" || path.Dir(r.TestPath) != path.Dir(r.Path) ||
				r.Replacement != "" || r.Test != "" || r.Regression != migration.TestName {
				return errors.New("expected a reviewed Node.js dual-verification template")
			}
		} else if r.Replacement == "" || r.Test == "" {
			return errors.New("missing replacement or test")
		}
		if _, err := hex.DecodeString(r.SHA); err != nil {
			return err
		}
		switch r.Scope {
		case "core-library":
			if r.Mechanism != "implementation-repair" {
				return errors.New("expected implementation repair")
			}
		case "integration":
			if r.Mechanism != "usage-repair" && r.Mechanism != "workaround" && r.Mechanism != "signature-migration" {
				return errors.New("invalid integration repair")
			}
			if r.Mechanism == "workaround" && (r.Residual == "" || r.RemoveWhen == "") {
				return errors.New("missing workaround lifecycle")
			}
		default:
			return errors.New("invalid recipe scope")
		}
		seen[r.ID] = true
	}
	return nil
}
func Plan(root string, c config.Config, report *inventory.Report, recipes []Recipe) ([]Candidate, error) {
	if err := validateRecipes(recipes); err != nil {
		return nil, err
	}
	var out []Candidate
	targets := map[string]int{}
	ownership := map[string]bool{}
	for _, f := range report.Findings {
		if !f.Substantiated || f.Fixed == "" || !c.Includes(f.Path) {
			continue
		}
		runtime, ecosystem := "", "Go"
		switch {
		case f.RuleID == "osv-go-crypto" && f.Path == "go.mod" && c.Includes("go.sum"):
		case f.RuleID == "osv-npm-crypto" && f.Path == "package-lock.json" && c.Includes("package.json"):
			runtime, ecosystem = c.Validation.JavaScript, "npm"
		default:
			continue
		}
		if _, ok := ownership[ecosystem]; !ok {
			ownership[ecosystem] = c.AllowsUpgrade(root, ecosystem)
		}
		if !ownership[ecosystem] {
			continue
		}
		files, err := inventory.Upgrade(root, f)
		if err != nil {
			report.Gaps = append(report.Gaps, "No safe manifest edit for "+f.ID)
			continue
		}
		key := Digest([]string{f.Path, f.Package, f.Fixed})
		if i, ok := targets[key]; ok {
			out[i].Related = append(out[i].Related, f)
			continue
		}
		targets[key] = len(out)
		out = append(out, Candidate{
			Finding: f, Files: files, Runtime: runtime,
			TypeScript:    ecosystem == "npm" && report.Coverage.TypeScript > 0,
			Compatibility: "Verify the resolved " + ecosystem + " graph and the project test suite. Production reachability remains unknown.",
			Recovery:      "Restore the previous manifests only if an alternative mitigation protects affected callers.",
		})
	}
	t, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer t.Close()
	for _, r := range recipes {
		if !c.Includes(r.Path) || !c.Includes(r.TestPath) {
			continue
		}
		info, err := t.Lstat(r.Path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 1<<20 {
			continue
		}
		src, err := t.ReadFile(r.Path)
		if err != nil {
			return nil, err
		}
		if Hash(src) != r.SHA {
			continue
		}
		if _, err = t.Lstat(r.TestPath); !errors.Is(err, os.ErrNotExist) {
			report.Gaps = append(report.Gaps, "Regression path unavailable for recipe "+r.ID)
			continue
		}
		decision, ok := bindPolicy(report, c, r, src)
		if !ok {
			continue
		}
		desc := r.Compatibility
		if r.Signature != nil {
			if c.Validation.JavaScript != "node" {
				report.Gaps = append(report.Gaps, "Dual verification requires a Node.js-only policy for "+r.ID)
				continue
			}
			replacement, test := r.Signature.Generate(src, r.Path)
			if len(replacement)+len(test) > 1<<20 {
				return nil, errors.New("generated migration exceeds repair size limit")
			}
			r.Replacement, r.Test = string(replacement), string(test)
			desc += " " + r.Signature.Rollout()
		}
		if r.Mechanism == "workaround" {
			desc += " Residual exposure: " + r.Residual + ". Remove when: " + r.RemoveWhen
		}
		f := inventory.Finding{ID: "recipe-" + r.ID, RuleID: r.ID, Path: r.Path, Scope: r.Scope, Mechanism: r.Mechanism, Title: r.Title, Description: desc, Evidence: r.Basis}
		if decision != nil {
			f.ID = decision.ID
			f.RuleID = decision.Advisory
			f.Evidence = decision.Source + " " + r.Basis
			f.Substantiated = true
		}
		report.Findings = append(report.Findings, f)
		item := Candidate{Policy: decision, Finding: f, Regression: r.Regression, Files: map[string][]byte{r.Path: []byte(r.Replacement), r.TestPath: []byte(r.Test)}, Compatibility: desc, Recovery: r.Recovery, Private: r.Private}
		item.Signature = r.Signature
		if r.Runtime != "" {
			item.TestPath, item.Runtime = r.TestPath, r.Runtime
			item.TypeScript = report.Coverage.TypeScript > 0 || worker.IsTypeScript(r.Path) || worker.IsTypeScript(r.TestPath)
			// Repository policy can add a runtime, never omit one required by the recipe.
			if c.Validation.JavaScript != r.Runtime {
				item.Runtime = "both"
			}
		}
		out = append(out, item)
	}
	// Preserve registry priority including deadlines, then retain existing order.
	rank := map[string]int{}
	for i, d := range report.Decisions {
		rank[d.ID] = i
	}
	slices.SortStableFunc(out, func(a, b Candidate) int {
		if a.Policy == nil && b.Policy == nil {
			return 0
		}
		if a.Policy == nil {
			return 1
		}
		if b.Policy == nil {
			return -1
		}
		return rank[a.Policy.ID] - rank[b.Policy.ID]
	})
	if len(out) > 0 {
		hints, err := impact.Scan(root, c.Includes)
		if err != nil {
			return nil, err
		}
		unknown := hints.Assess(0, 0, 0)
		for i := range out {
			out[i].limits = c.Validation.Limits
			out[i].Impact = unknown
			if s := out[i].Signature; s != nil {
				out[i].Impact = hints.Assess(64, s.RawBytes(), 64+s.RawBytes())
			}
		}
	}
	return out, nil
}

// Ignored suppresses a grouped upgrade only when every independent basis is suppressed.
func (p Candidate) Ignored(c config.Config, entries map[string]config.Ignore, now time.Time) bool {
	for _, f := range append([]inventory.Finding{p.Finding}, p.Related...) {
		alg := ""
		if p.Policy != nil {
			alg = p.Policy.Algorithm
		}
		if c.Ignored(f.ID, f.RuleID, now) || c.UpdateIgnored(f.Path, alg, f.RuleID) {
			continue
		}
		i, ok := entries[f.ID]
		if !ok || i.Expires != nil && !i.Expires.After(now) {
			return false
		}
	}
	return true
}
func (p Candidate) Key() string {
	if p.Finding.Package != "" {
		return Digest([]string{p.Finding.Package, p.Finding.Path, p.Finding.Fixed})[:32]
	}
	return Digest([]string{p.Finding.ID, p.Finding.Path, p.Finding.Fixed})[:32]
}
func (p Candidate) Job(repo int64, sha, image string, c config.Config) worker.Job {
	l := c.Validation.Limits
	j := worker.Job{ID: ID(), RepoID: repo, SourceSHA: sha, Image: image, Files: p.Files, Regression: p.Regression, Module: p.Finding.Package, From: p.Finding.Current, Version: p.Finding.Fixed, Limits: worker.Limits{LatencyPct: l.Latency, MemoryPct: l.Memory, ArtifactBytes: l.Artifact}}
	if p.SourcePatch() {
		// Do not give workers mutable aliases of the approved source or oracle.
		j.Files = make(map[string][]byte, len(p.Files))
		for path, data := range p.Files {
			j.Files[path] = slices.Clone(data)
		}
	}
	j.Runtime, j.TestPath, j.TypeScript = p.Runtime, p.TestPath, p.TypeScript
	j.Signature = p.Signature
	j.TagBench = p.Goal.GoTag()
	if g := p.Goal; g != nil && !g.GoTag() {
		j.DigestBench = &worker.DigestBenchmark{Algorithm: g.Algorithm, Encoding: g.Encoding, Copy: p.copyView}
	}
	j.Digest = Digest([]any{j, c, p.Finding, p.Related, j.Profile()})
	return j
}
func (p Candidate) Notes() string {
	return fmt.Sprintf("%s\n\nCompatibility: %s\n\nRecovery: %s", p.Finding.Title, p.Compatibility, p.Recovery)
}
func (p Candidate) Verified(job worker.Job, result worker.Result) bool {
	if p.pySite != nil || p.Goal.PythonSource() {
		if p.pySite == nil || p.Private || p.Finding.Scope != "integration" || !p.Goal.PythonSource() || *p.Goal != p.pySite.goal || p.Runtime != "python" || p.TypeScript ||
			p.TestPath != pythonTestPath(p.Goal.Path) || p.Finding.Path != p.Goal.Path || p.Regression != "TestDigestContract" {
			return false
		}
	}
	if p.tsSite != nil && (!p.Goal.TypeScriptSource() || *p.Goal != p.tsSite.goal ||
		p.TestPath != tsTestPath(p.Goal.Path) || p.Runtime != "both" || !p.TypeScript ||
		p.Finding.Path != p.Goal.Path || p.Regression != "TestDigestContract") {
		return false
	}
	if p.SourcePatch() && (p.sourceFilesDigest == "" || p.sourceFilesDigest != Digest(p.Files) ||
		p.sourceFilesDigest != Digest(job.Files) || p.sourceFilesDigest != Digest(result.Files)) {
		return false
	}
	if job.TagBench != p.Goal.GoTag() {
		return false
	}
	digest := p.Goal != nil && !p.Goal.GoTag()
	if digest != (job.DigestBench != nil) || digest && (job.DigestBench.Algorithm != p.Goal.Algorithm || job.DigestBench.Encoding != p.Goal.Encoding || job.DigestBench.Copy != p.copyView) {
		return false
	}
	if (p.Signature == nil) != (job.Signature == nil) || p.Signature != nil && *p.Signature != *job.Signature {
		return false
	}
	if job.TypeScript != p.TypeScript || job.Runtime != p.Runtime || job.TestPath != p.TestPath || job.Module != p.Finding.Package || job.From != p.Finding.Current || job.Version != p.Finding.Fixed {
		return false
	}
	eligible := p.Finding.Substantiated && job.Module != "" && result.Resolved || job.Regression != "" && p.Regression == job.Regression && p.Finding.Evidence != ""
	return eligible && worker.CheckResult(job, result) == nil
}

// ImpactMarkdown is shared by the pull request and local preview.
func (p Candidate) ImpactMarkdown(result *worker.Result) string {
	body := p.Impact.Markdown()
	if result != nil && result.Passed && result.TagCosts != nil {
		body += "\n" + result.TagCosts.Markdown()
	}
	if p.limits.OperationLatency > 0 {
		body += fmt.Sprintf("\nCandidate operation latency ceiling %d µs.\n", p.limits.OperationLatency)
	}
	if p.limits.OperationCPU > 0 {
		body += fmt.Sprintf("\nCandidate operation CPU ceiling %d µs.\n", p.limits.OperationCPU)
	}
	if p.Goal != nil && result != nil && result.Passed && result.DigestCosts != nil {
		body += "\n" + result.DigestCosts.Markdown()
	}
	if s := p.Signature; s != nil {
		body += fmt.Sprintf("\nSignature migration from %s to %s. The rollout format requires both signatures.\n", s.From, s.To)
		if s.MaxDualSignUS > 0 {
			body += fmt.Sprintf("\nSigning ceiling is %d µs.\n", s.MaxDualSignUS)
		}
		if s.MaxDualVerifyUS > 0 {
			body += fmt.Sprintf("\nVerification ceiling is %d µs.\n", s.MaxDualVerifyUS)
		}
		if result != nil && result.Passed && result.Signature != nil {
			body += "\n" + result.Signature.Markdown()
		} else {
			body += "\nSigning and verification timings are pending validation.\n"
		}
	}
	return body
}

// A passing regression test alone cannot establish rollout compatibility.
func (p Candidate) Hold(result worker.Result) string {
	var reasons []string
	if why := result.OperationHold(p.limits.OperationLatency, p.limits.OperationCPU, p.limits.RequireMeasurements); why != "" {
		reasons = append(reasons, why)
	}
	if p.Signature == nil {
		return strings.Join(reasons, " ")
	}
	if p.Impact.Blocked {
		reasons = append(reasons, "Resolve the storage and transport limits in the impact diff.")
	}
	if result.Signature.Exceeds(p.Signature) {
		reasons = append(reasons, "The dual-signature operation exceeds its latency ceiling or lacks measurements.")
	}
	return strings.Join(reasons, " ")
}
