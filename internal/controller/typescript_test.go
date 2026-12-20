package controller

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/worker"
)

const testCompiler = "typescript6.0.3+esbuild0.28.2"

func checkTypeScriptReview(t *testing.T, image string) {
	t.Helper()
	s, r, st := jsReview(t, "../../examples/typescript", "../../docs/examples/typescript.json")
	if image != "" {
		s.C.JSImage = image
		s.Run = worker.Run
	}
	if err := s.review(t.Context(), s.Grants[1], &st); err != nil || len(r.published) != 2 {
		for _, rec := range st.Records {
			t.Logf("validation: %+v", rec.Validation)
		}
		t.Fatalf("expected draft then promotion, got %d writes (%v), gaps %v", len(r.published), err, st.Report.Gaps)
	}
	draft, ready := r.published[0], r.published[1]
	evidence := st.Records[ready.Key].Validation
	if draft.Ready || !strings.Contains(draft.Body, "TypeScript type checking") || strings.Contains(draft.Body, "passed type checking") ||
		!ready.Ready || ready.ExpectedHead == "" || len(ready.Files["badge.tsx"]) == 0 ||
		evidence == nil || !evidence.Passed || evidence.Compiler == "" || !strings.Contains(ready.Body, evidence.Compiler) ||
		!strings.Contains(ready.Body, "TypeScript measurements") || !strings.Contains(ready.Body, "Node.js and Chromium") {
		t.Fatal("TSX promotion missing the typed diff, runtime or compiler evidence")
	}
}

func TestTypeScriptReview(t *testing.T) { checkTypeScriptReview(t, "") }

func TestDockerTypeScriptReview(t *testing.T) {
	image := os.Getenv("CIPHERMEND_JS_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("requires the pinned JS image with TypeScript")
	}
	checkTypeScriptReview(t, image)
}

func TestTypeScriptCompilerRequired(t *testing.T) {
	for _, kind := range []string{"tsx", "npm"} {
		t.Run(kind, func(t *testing.T) {
			fixture, recipes := "../../examples/typescript", "../../docs/examples/typescript.json"
			if kind == "npm" {
				fixture, recipes = npmProject(t), ""
				// Type checking is required for manifest-only repairs even
				// when the TypeScript file contains no cryptographic calls.
				if err := os.WriteFile(filepath.Join(fixture, "client.ts"), []byte("export const id: number = 1"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			s, r, st := jsReview(t, fixture, recipes)
			mock := s.Run
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				if !j.TypeScript || j.Profile() != worker.JSProfile || j.Image != s.C.JSImage {
					t.Fatal("typed job lost its validation requirements")
				}
				result, err := mock(ctx, root, j)
				result.Compiler = ""
				return result, err
			}
			if err := s.review(t.Context(), s.Grants[1], &st); err == nil || len(r.published) != 1 || r.published[0].Ready {
				t.Fatal("expected an investigation draft without compiler evidence")
			}
			s.Run = mock
			if err := s.review(t.Context(), s.Grants[1], &st); err != nil || len(r.published) != 2 ||
				!r.published[1].Ready || !strings.Contains(r.published[1].Body, testCompiler) {
				t.Fatal("expected promotion after type checking", err)
			}
		})
	}
}
