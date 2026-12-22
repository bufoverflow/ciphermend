package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func pythonReview(t *testing.T) (*Service, *testRemote, Grant, State, sourceReplies) {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../../examples/python")); err != nil {
		t.Fatal(err)
	}
	cfg := "version: 1\nexecution: {backend: hosted}\nmodel: {profile: managed}\nbudget: {monthly_usd: '1.00'}\nvalidation: {profile: python-linux-amd64-v1}\n"
	if err := os.WriteFile(filepath.Join(root, config.Path), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	s, r, st := jsReview(t, root, "")
	s.C.PythonImage = "python@sha256:" + strings.Repeat("c", 64)
	g := s.Grants[1]
	g.Profile, g.providerToken, g.Ceiling = "managed", "test-key", "1.00"
	raw, err := os.ReadFile("../../docs/examples/python-source-goals.json")
	if err != nil {
		t.Fatal(err)
	}
	g.goals, err = repair.LoadGoals(raw)
	if err != nil || len(g.goals) != 1 {
		t.Fatal("invalid Python goal", err)
	}
	return s, r, g, st, sourceReplies{language: "python", factory: "hashes.sha256", param: "payload", algorithm: "sha256", body: "selected_state = hashes.sha256(payload)\nreturn selected_state.hexdigest()", verdict: model.ContractMatch}
}

func TestPythonSourceBeforeWorker(t *testing.T) {
	for _, scenario := range []string{"no image", "unsupported pin", "unverified visibility", "budget", "reroute", "backing", "injection", "mismatch", "decline"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, g, st, a := pythonReview(t)
			n := int32(1)
			switch scenario {
			case "no image":
				s.C.PythonImage, n = "", 0
			case "unsupported pin":
				g.goals[0].SHA, n = strings.Repeat("0", 64), 0
			case "unverified visibility":
				n = 0
				old := s.Remote
				s.Remote = func(ctx context.Context, g Grant) (Remote, error) {
					original, err := old(ctx, g)
					return struct{ Remote }{original}, err
				}
			case "budget":
				a.budget = true
			case "reroute":
				a.fallback = true
			case "backing":
				a.body = strings.Replace(a.body, "payload", "payload.obj", 1)
			case "injection":
				a.body = "import pathlib\n" + a.body
			case "mismatch":
				a.verdict, n = model.ContractMismatch, 2
			case "decline":
				a.body = "DEFER"
			}
			calls := installSourceModel(t, s, a)
			s.Run = func(context.Context, string, worker.Job) (worker.Result, error) {
				t.Fatal("unapproved Python patch reached the worker")
				return worker.Result{}, nil
			}
			err := s.review(t.Context(), g, &st)
			if (err != nil) != (scenario == "no image") || len(r.published) != 0 || calls.Load() != n || st.Deferred != a.budget {
				t.Fatalf("wrong disposition %v, calls %d, state %s", err, calls.Load(), st.Status)
			}
			for _, rec := range st.Records {
				if rec.Program != "" || rec.Validation != nil || rec.ContractReview == "match" || rec.Release != nil && rec.Release.Status != "held" {
					t.Fatal("acquired publication evidence")
				}
			}
		})
	}
}

func TestPythonSourceReview(t *testing.T) {
	for _, scenario := range []string{"replay", "copied", "file", "oracle", "stale", "wrong benchmark", "cross runtime", "missing regression", "failed suite"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, g, st, a := pythonReview(t)
			if scenario == "copied" {
				a.copied = true
				a.body = strings.Replace(a.body, "payload", "payload.tobytes()", 1)
			}
			src := g.goals[0].Path
			calls := installSourceModel(t, s, a)
			validations := 0
			var approved string
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				if calls.Load() != 2 || j.Image != s.C.PythonImage || j.Profile() != worker.PythonProfile || j.TypeScript || j.Runtime != "python" || j.DigestBench == nil || j.DigestBench.Copy != a.copied || len(j.Files) != 2 || j.TestPath != "test_fingerprint_ciphermend.py" || j.Regression != "TestDigestContract" {
					t.Fatal("unapproved validation request")
				}
				if !bytes.Contains(j.Files[src], []byte(strings.ReplaceAll(a.body, "\n", "\n    "))) || bytes.Contains(j.Files[j.TestPath], []byte("selected_state")) || !bytes.Contains(j.Files[j.TestPath], []byte("memoryview")) {
					t.Fatal("wrong body or regression")
				}
				approved = repair.Digest(j.Files)
				validations++
				res, err := passing(ctx, root, j)
				res.Profile, res.Toolchain, res.Runtime, res.Runtimes = j.Profile(), "python3.13.18", j.Runtime, []string{"python"}
				res.DigestCosts = sourceDigestCosts(j, res.Toolchain)
				switch scenario {
				case "file":
					res.Files[src][0] ^= 1
				case "oracle":
					res.Files[j.TestPath][0] ^= 1
				case "stale":
					r.head = strings.Repeat("8", 40)
				case "wrong benchmark":
					res.DigestCosts.AfterBytes++
				case "cross runtime":
					res.Runtimes = []string{"node"}
				case "missing regression":
					res.Regression = ""
				case "failed suite":
					res.Passed = false
				}
				return res, err
			}
			for attempt := 1; attempt <= 2; attempt++ {
				err := s.review(t.Context(), g, &st)
				if calls.Load() != 2 || validations != attempt {
					t.Fatalf("wanted two calls and %d validations, got %d and %d: %v", attempt, calls.Load(), validations, err)
				}
				if scenario != "replay" && scenario != "copied" {
					if err == nil || len(r.published) != 0 {
						t.Fatal("published unsupported, stale or mismatched Python evidence")
					}
					return
				}
				if err != nil || len(r.published) != attempt {
					t.Fatal("missing publication", err)
				}
				pr := r.published[attempt-1]
				rec := st.Records[pr.Key]
				if !pr.Ready || !pr.PrivateOnly || rec.Program != "PY-SHA256|"+repair.Hash(pr.Files[src]) || rec.ContractReview != "match" || rec.ModelState != "source_accepted" || rec.Validation == nil || !rec.Validation.Passed || rec.Release == nil || rec.Release.FilesDigest != approved || repair.Digest(pr.Files) != approved || !strings.Contains(pr.Body, "Model-authored Python source") || !strings.Contains(pr.Body, "Python measurements") || strings.Contains(pr.Body, "Node.js") {
					t.Fatal("wrong provenance or publication evidence")
				}
				state, err := json.Marshal(st)
				if err != nil || bytes.Contains(state, []byte("selected_state")) || strings.Contains(pr.Body+pr.ReleaseNotes, "selected_state") {
					t.Fatal("generated source in status")
				}
			}
		})
	}
}

func TestDockerPythonSourcePatch(t *testing.T) {
	image := os.Getenv("CIPHERMEND_PYTHON_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("requires pinned Python validator")
	}
	s, r, g, st, a := pythonReview(t)
	s.C.PythonImage, s.Run = image, worker.Run
	calls := installSourceModel(t, s, a)
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || len(r.published) != 1 || !r.published[0].Ready || !bytes.Contains(r.published[0].Files[g.goals[0].Path], []byte("selected_state")) {
		t.Fatal("expected a validated Python PR")
	}
}
