package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type jsRemote struct {
	*testRemote
	fixture string
}

func (r *jsRemote) Snapshot(_ context.Context, root string) (string, error) {
	return r.snapshot, os.CopyFS(root, os.DirFS(r.fixture))
}

// Build the historical test project in a temporary directory so the package
// never becomes a dependency of Ciphermend or its Web Crypto example.
func npmProject(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../tools/js-image/packages.json")
	var pins []struct {
		Name, Version string
		Dist          struct{ Integrity, Tarball string }
	}
	if err != nil || json.Unmarshal(b, &pins) != nil || len(pins) < 2 || pins[0].Name != "crypto-js" || pins[0].Version != "4.1.1" {
		t.Fatal("missing historical npm pins", err)
	}
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".github"), 0700); err != nil {
		t.Fatal(err)
	}
	for file, src := range map[string]string{
		config.Path:         "version: 1\nexecution: {backend: hosted}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\nvalidation: {javascript: node}\n",
		"package.json":      `{"name":"fixture","version":"1.0.0","dependencies":{"crypto-js":"4.1.1"},"scripts":{"test":"node suite.cjs"}}`,
		"package-lock.json": fmt.Sprintf(`{"name":"fixture","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"fixture","version":"1.0.0","dependencies":{"crypto-js":"4.1.1"}},"node_modules/crypto-js":{"version":"4.1.1","resolved":%q,"integrity":%q}}}`, pins[0].Dist.Tarball, pins[0].Dist.Integrity),
		"suite.cjs": `const { SHA256 } = require('crypto-js')
const assert = require('node:assert/strict')
assert.equal(SHA256('abc').toString(), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')
`,
	} {
		if err := os.WriteFile(filepath.Join(root, file), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func jsReview(t *testing.T, fixture, recipes string) (*Service, *testRemote, State) {
	t.Helper()
	s, remote, _ := setupReview(t)
	repo := &jsRemote{testRemote: remote, fixture: fixture}
	s.Remote = func(context.Context, Grant) (Remote, error) { return repo, nil }
	s.C.Image = ""
	s.C.JSImage = "validator@sha256:" + strings.Repeat("e", 64)
	s.C.NPMCatalog = "../../tools/js-image/packages.json"
	s.C.Catalog = "../../docs/examples/npm-advisory.json"
	s.C.Grants[0].Recipes = recipes
	s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
		result, err := passing(ctx, root, j)
		result.Profile = j.Profile()
		result.Runtime = j.Runtime
		result.Runtimes = []string{"node"}
		result.Toolchain = "node26.15.0"
		if j.TypeScript {
			result.Compiler = testCompiler
		}
		if j.Runtime == "both" {
			result.Runtimes = append(result.Runtimes, "browser")
			result.Toolchain += "+chromium160.0.8195.19"
		}
		return result, err
	}
	if err := s.Init(nil); err != nil {
		t.Fatal(err)
	}
	st, err := s.load(1)
	if err != nil {
		t.Fatal(err)
	}
	return s, remote, st
}

func TestJSReviewGuards(t *testing.T) {
	for _, scenario := range []string{"promote", "missing browser", "disabled image", "untrusted image", "blocked cost limit"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, st := jsReview(t, "../../examples/javascript", "../../docs/examples/webcrypto.json")
			switch scenario {
			case "disabled image":
				s.C.JSImage = ""
			case "untrusted image":
				s.C.JSImage = "example:latest"
				if s.Init(nil) == nil {
					t.Fatal("accepted mutable tag")
				}
				return
			case "missing browser", "blocked cost limit":
				mocked := s.Run
				s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
					if j.Image != s.C.JSImage || j.Runtime != "both" || j.Profile() != worker.JSProfile {
						t.Fatal("incorrect worker")
					}
					result, err := mocked(ctx, root, j)
					if scenario == "missing browser" {
						result.Runtimes = []string{"node"}
					} else {
						// A successful worker response is insufficient without valid measurements.
						result.Candidate = nil
					}
					return result, err
				}
			}
			err := s.review(t.Context(), s.Grants[1], &st)
			if scenario == "promote" {
				if err != nil || len(r.published) != 2 || r.published[0].Ready || !r.published[1].Ready || !strings.Contains(r.published[1].Body, "Node.js and Chromium") || !strings.Contains(r.published[1].Body, worker.JSProfile) {
					t.Fatal("failed to promote verified JS change", err, st.Status)
				}
			} else if err == nil || len(r.published) > 1 || len(r.published) == 1 && r.published[0].Ready {
				t.Fatal("promoted without matching evidence")
			}
		})
	}
}

func checkNPMReview(t *testing.T, image string) {
	t.Helper()
	s, r, st := jsReview(t, npmProject(t), "")
	if image != "" {
		s.C.JSImage = image
		s.Run = worker.Run
	}
	err := s.review(t.Context(), s.Grants[1], &st)
	if err != nil || len(r.published) != 1 {
		for _, rec := range st.Records {
			t.Logf("validation: %+v", rec.Validation)
		}
		t.Fatalf("expected one verified PR, got %d (%v), gaps %v", len(r.published), err, st.Report.Gaps)
	}
	p := r.published[0]
	if !p.Ready || p.Scope != "integration" || p.Package != "crypto-js" || p.Fixed != "4.2.0" || len(p.Files) != 2 ||
		!strings.Contains(string(p.Files["package-lock.json"]), "crypto-js-4.2.0.tgz") ||
		!strings.Contains(string(p.Files["package.json"]), `"crypto-js":"4.2.0"`) ||
		!strings.Contains(p.Body, "GHSA-xwcq-pm8m-c4vf") || !strings.Contains(p.Body, "JavaScript measurements") ||
		!st.Records[p.Key].Validation.Resolved {
		t.Fatal("incomplete npm delivery")
	}
}
func TestNPMReview(t *testing.T) { checkNPMReview(t, "") }
func TestDockerNPMReview(t *testing.T) {
	image := os.Getenv("CIPHERMEND_JS_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("requires the pinned JS image")
	}
	checkNPMReview(t, image)
}
