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
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type Recipe struct {
	ID            string `json:"id"`
	Title         string `json:"title"`
	Scope         string `json:"scope"`
	Mechanism     string `json:"mechanism"`
	Path          string `json:"path"`
	SHA           string `json:"original_sha256"`
	Replacement   string `json:"replacement"`
	TestPath      string `json:"test_path"`
	Test          string `json:"test"`
	Regression    string `json:"regression"`
	Runtime       string `json:"runtime,omitempty"`
	Basis         string `json:"basis"`
	Compatibility string `json:"compatibility"`
	Recovery      string `json:"recovery"`
	Residual      string `json:"residual,omitempty"`
	RemoveWhen    string `json:"remove_when,omitempty"`
	Private       bool   `json:"private,omitempty"`
}
type Candidate struct {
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
	seen := map[string]bool{}
	for _, r := range recipes {
		if r.ID == "" || seen[r.ID] || r.Title == "" || !validRecipePaths(r) || len(r.SHA) != 64 || r.Replacement == "" || r.Test == "" || len(r.Replacement)+len(r.Test) > 1<<20 || r.Basis == "" || r.Compatibility == "" || r.Recovery == "" {
			return nil, errors.New("incomplete or unsafe repair recipe")
		}
		if _, err := hex.DecodeString(r.SHA); err != nil {
			return nil, err
		}
		switch r.Scope {
		case "core-library":
			if r.Mechanism != "implementation-repair" {
				return nil, errors.New("expected implementation repair")
			}
		case "integration":
			if r.Mechanism != "usage-repair" && r.Mechanism != "workaround" {
				return nil, errors.New("invalid integration repair")
			}
			if r.Mechanism == "workaround" && (r.Residual == "" || r.RemoveWhen == "") {
				return nil, errors.New("missing workaround lifecycle")
			}
		default:
			return nil, errors.New("invalid recipe scope")
		}
		seen[r.ID] = true
	}
	return recipes, nil
}
func Plan(root string, c config.Config, report *inventory.Report, recipes []Recipe) ([]Candidate, error) {
	var out []Candidate
	targets := map[string]int{}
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
		desc := r.Compatibility
		if r.Mechanism == "workaround" {
			desc += " Residual exposure: " + r.Residual + ". Remove when: " + r.RemoveWhen
		}
		f := inventory.Finding{ID: "recipe-" + r.ID, RuleID: r.ID, Path: r.Path, Scope: r.Scope, Mechanism: r.Mechanism, Title: r.Title, Description: desc, Evidence: r.Basis}
		report.Findings = append(report.Findings, f)
		item := Candidate{Finding: f, Regression: r.Regression, Files: map[string][]byte{r.Path: []byte(r.Replacement), r.TestPath: []byte(r.Test)}, Compatibility: desc, Recovery: r.Recovery, Private: r.Private}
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
	return out, nil
}

// Ignored suppresses a grouped upgrade only when every independent basis is suppressed.
func (p Candidate) Ignored(c config.Config, entries map[string]config.Ignore, now time.Time) bool {
	for _, f := range append([]inventory.Finding{p.Finding}, p.Related...) {
		if c.Ignored(f.ID, f.RuleID, now) {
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
	j.Runtime, j.TestPath, j.TypeScript = p.Runtime, p.TestPath, p.TypeScript
	j.Digest = Digest([]any{j, c, p.Finding, p.Related, j.Profile()})
	return j
}
func (p Candidate) Notes() string {
	return fmt.Sprintf("%s\n\nCompatibility: %s\n\nRecovery: %s", p.Finding.Title, p.Compatibility, p.Recovery)
}
func (p Candidate) Verified(job worker.Job, result worker.Result) bool {
	if job.TypeScript != p.TypeScript || job.Runtime != p.Runtime || job.TestPath != p.TestPath || job.Module != p.Finding.Package || job.From != p.Finding.Current || job.Version != p.Finding.Fixed {
		return false
	}
	eligible := p.Finding.Substantiated && job.Module != "" && result.Resolved || job.Regression != "" && p.Regression == job.Regression && p.Finding.Evidence != ""
	return eligible && worker.CheckResult(job, result) == nil
}
