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

func tsReviewFixture(t *testing.T, ext string) (*Service, *testRemote, Grant, State, sourceReplies) {
	t.Helper()
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../../examples/typescript")); err != nil {
		t.Fatal(err)
	}
	cfg := "version: 1\nexecution: {backend: hosted}\nmodel: {profile: managed}\nbudget: {monthly_usd: '1.00'}\nvalidation: {javascript: node}\n"
	if err := os.WriteFile(filepath.Join(root, config.Path), []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	s, r, st := jsReview(t, root, "")
	g := s.Grants[1]
	g.Profile, g.providerToken, g.Ceiling = "managed", "test-key", "1.00"
	raw, err := os.ReadFile("../../docs/examples/ts-source-goals.json")
	if err != nil {
		t.Fatal(err)
	}
	goals, err := repair.LoadGoals(raw)
	if err != nil || len(goals) != 2 {
		t.Fatal("invalid TypeScript goal examples", err)
	}
	for _, goal := range goals {
		if filepath.Ext(goal.Path) == "."+ext {
			g.goals = []repair.Goal{goal}
		}
	}
	if len(g.goals) != 1 {
		t.Fatal("missing typed goal")
	}
	replies := sourceReplies{language: ext, algorithm: g.goals[0].Algorithm, output: "hash", verdict: model.ContractMatch}
	if ext == "ts" {
		replies.param = "input"
		replies.body = "const chosenBytes = input;\nconst hash = await globalThis.crypto.subtle.digest('SHA-384', chosenBytes);"
	} else {
		replies.param, replies.copied = "bytes", true
		replies.body = "const chosenBytes = new Uint8Array(bytes);\nconst hash = await globalThis.crypto.subtle.digest('SHA-256', chosenBytes);"
	}
	return s, r, g, st, replies
}

func TestTypeScriptSourceRejectedBeforeWorker(t *testing.T) {
	for _, ext := range []string{"ts", "tsx"} {
		for _, scenario := range []string{"jsx injection", "changes algorithm", "typed fallback", "backing buffer", "missing verdict", "budget", "rerouted", "visibility unknown", "stale pin", "decline"} {
			t.Run(ext+"/"+scenario, func(t *testing.T) {
				s, r, g, st, a := tsReviewFixture(t, ext)
				n := int32(1)
				switch scenario {
				case "jsx injection":
					a.body += "\nreturn <img src={location.href} />"
				case "changes algorithm":
					a.body = strings.Replace(a.body, "SHA-"+a.algorithm[3:], "SHA-512", 1)
				case "typed fallback":
					a.body = "VIEW|" + strings.ToUpper(a.algorithm) + "|HEX"
				case "backing buffer":
					a.body = strings.Replace(a.body, a.param, a.param+".buffer", 1)
				case "missing verdict":
					a.verdict, n = model.ContractMismatch, 2
				case "budget":
					a.budget = true
				case "rerouted":
					a.fallback = true
				case "visibility unknown":
					n = 0
					old := s.Remote
					s.Remote = func(ctx context.Context, g Grant) (Remote, error) {
						original, err := old(ctx, g)
						return struct{ Remote }{original}, err
					}
				case "stale pin":
					g.goals[0].SHA, n = strings.Repeat("0", 64), 0
				case "decline":
					a.body = "DEFER"
				}
				calls := installSourceModel(t, s, a)
				s.Run = func(context.Context, string, worker.Job) (worker.Result, error) {
					t.Fatal("rejected patch reached the worker")
					return worker.Result{}, nil
				}
				if err := s.review(t.Context(), g, &st); err != nil || len(r.published) != 0 || calls.Load() != n || st.Deferred != a.budget {
					t.Fatalf("invalid disposition %v, calls %d, state %s", err, calls.Load(), st.Status)
				}
				for _, rec := range st.Records {
					if rec.Program != "" || rec.Validation != nil || rec.ContractReview == "match" || rec.Release != nil && rec.Release.Status != "held" {
						t.Fatal("rejected output retained evidence")
					}
				}
			})
		}
	}
}

func sourceDigestCosts(j worker.Job, toolchain string) *worker.DigestCosts {
	node, _, _ := strings.Cut(toolchain, "+")
	width := map[string]int{"sha256": 64, "sha384": 96, "sha512": 128}[j.DigestBench.Algorithm]
	value := worker.OperationCost{NS: 100000, CPU: 100}
	samples := []worker.OperationCost{value, value, value}
	return &worker.DigestCosts{DigestBenchmark: *j.DigestBench, Toolchain: node, BeforeBytes: width, AfterBytes: width, Cases: []worker.DigestCase{
		{ViewBytes: 1024, BackingBytes: 2048, Batch: 1024, Before: samples, After: samples},
		{ViewBytes: 1 << 20, BackingBytes: 2 << 20, Batch: 8, Before: samples, After: samples},
	}}
}

func TestTypeScriptSourceReview(t *testing.T) {
	for _, ext := range []string{"ts", "tsx"} {
		for _, scenario := range []string{"replay", "missing compiler", "missing browser", "substitute source", "substitute oracle", "stale base", "wrong benchmark", "missing test"} {
			t.Run(ext+"/"+scenario, func(t *testing.T) {
				s, r, g, st, a := tsReviewFixture(t, ext)
				calls := installSourceModel(t, s, a)
				run := s.Run
				src := g.goals[0].Path
				validations := 0
				var approved string
				s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
					if calls.Load() != 2 || !j.TypeScript || j.Runtime != "both" || j.DigestBench == nil ||
						j.DigestBench.Copy != a.copied || len(j.Files) != 2 || j.Regression != "TestDigestContract" ||
						j.TestPath != strings.TrimSuffix(src, "."+ext)+".ciphermend.ts" {
						t.Fatal("worker received unapproved job")
					}
					if !bytes.Contains(j.Files[src], []byte(strings.ReplaceAll(a.body, "\n", "\n  "))) ||
						bytes.Contains(j.Files[j.TestPath], []byte("chosenBytes")) ||
						!bytes.Contains(j.Files[j.TestPath], []byte("subarray")) {
						t.Fatal("wrong body or regression")
					}
					approved = repair.Digest(j.Files)
					validations++
					res, err := run(ctx, root, j)
					res.DigestCosts = sourceDigestCosts(j, res.Toolchain)
					switch scenario {
					case "missing compiler":
						res.Compiler = ""
					case "missing browser":
						res.Runtimes = []string{"node"}
					case "substitute source":
						res.Files[src][0] ^= 1
					case "substitute oracle":
						res.Files[j.TestPath][0] ^= 1
					case "stale base":
						r.head = strings.Repeat("7", 40)
					case "wrong benchmark":
						res.DigestCosts.Copy = !a.copied
					case "missing test":
						res.Regression = ""
					}
					return res, err
				}
				for attempt := 1; attempt <= 2; attempt++ {
					err := s.review(t.Context(), g, &st)
					if calls.Load() != 2 || validations != attempt {
						t.Fatalf("wanted 2 calls and %d validations, got %d and %d, %v", attempt, calls.Load(), validations, err)
					}
					if scenario != "replay" {
						if err == nil || len(r.published) != 0 {
							t.Fatal("published stale or mismatched evidence")
						}
						return
					}
					if err != nil || len(r.published) != attempt {
						t.Fatal("missing publication", err)
					}
					pr := r.published[attempt-1]
					rec := st.Records[pr.Key]
					if !pr.Ready || !pr.PrivateOnly || rec.Program != strings.ToUpper(ext)+"-SHA256|"+repair.Hash(pr.Files[src]) ||
						rec.ContractReview != "match" || rec.ModelState != "source_accepted" ||
						rec.Validation == nil || !rec.Validation.Passed || rec.Release == nil ||
						rec.Release.FilesDigest != approved || repair.Digest(pr.Files) != approved ||
						!strings.Contains(pr.Body, "Model-authored "+g.goals[0].TSLanguage()+" source") ||
						!strings.Contains(pr.Body, "Node.js and Chromium") {
						t.Fatal("validation, provenance or review disposition missing")
					}
					state, err := json.Marshal(st)
					if err != nil || bytes.Contains(state, []byte("chosenBytes")) || strings.Contains(pr.Body+pr.ReleaseNotes, "chosenBytes") {
						t.Fatal("generated source leaked into metadata")
					}
				}
				s.Run = run
				if err := s.review(t.Context(), g, &st); err == nil || calls.Load() != 2 || len(r.published) != 2 || len(r.invalidated) != 1 {
					t.Fatal("cached proposal bypassed revalidation")
				}
			})
		}
	}
}

func TestDockerTypeScriptSourcePatch(t *testing.T) {
	image := os.Getenv("CIPHERMEND_JS_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("requires pinned TypeScript validator")
	}
	for _, ext := range []string{"ts", "tsx"} {
		t.Run(ext, func(t *testing.T) {
			s, r, g, st, a := tsReviewFixture(t, ext)
			s.C.JSImage, s.Run = image, worker.Run
			calls := installSourceModel(t, s, a)
			if err := s.review(t.Context(), g, &st); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 2 || len(r.published) != 1 || !r.published[0].Ready || !bytes.Contains(r.published[0].Files[g.goals[0].Path], []byte("chosenBytes")) {
				t.Fatal("expected a validated TS source PR")
			}
		})
	}
}
