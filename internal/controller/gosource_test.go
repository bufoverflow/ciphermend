package controller

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/gates"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

// The extra result binding distinguishes the model's actual statements from
// the deterministic patch, even when both produce the same wire format.
const goSourceBody = "signer := hmac.New(sha256.New, key)\nsigner.Write(message)\nwireTag := signer.Sum(nil)\nreturn wireTag"

type goSourceRemote struct {
	*testRemote
	source []byte
}

func (r goSourceRemote) Snapshot(ctx context.Context, root string) (string, error) {
	sha, err := r.testRemote.Snapshot(ctx, root)
	if err != nil {
		return "", err
	}
	return sha, os.WriteFile(filepath.Join(root, "tag.go"), r.source, 0600)
}

type goSourceReply struct {
	body, verdict   string
	aliases, budget bool
	fallback        int32
}

func goSourceReview(t *testing.T, reply goSourceReply) (*Service, *testRemote, Grant, State, *atomic.Int32) {
	t.Helper()
	s, remote, st := setupReview(t)
	remote.config = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: managed}\nbudget: {monthly_usd: '1.00'}\n"
	g := s.Grants[1]
	g.Profile, g.providerToken, g.Ceiling, g.recipes = "managed", "test-go-key", "1.00", nil
	b, err := os.ReadFile("../../docs/examples/rawtag-goal.json")
	if err != nil {
		t.Fatal(err)
	}
	g.goals, err = repair.LoadGoals(b)
	if err != nil || len(g.goals) != 1 {
		t.Fatal("invalid Go goal fixture", err)
	}
	g.goals[0].Kind, g.goals[0].RequireModel = repair.GoSourcePatch, true
	fields := map[string]string{"task": "go-source-patch", "algorithm": "hmac-sha256", "encoding": "raw", "input": "bytes",
		"hmac_alias": "hmac", "sha_alias": "sha256", "key_param": "key", "message_param": "message"}
	if reply.aliases {
		fields["hmac_alias"], fields["sha_alias"], fields["key_param"], fields["message_param"] = "auth", "sum", "k", "data"
		src, err := os.ReadFile("../../examples/interop/tag.go")
		if err != nil {
			t.Fatal(err)
		}
		src = []byte(strings.NewReplacer("\"crypto/hmac\"", "auth \"crypto/hmac\"", "\"crypto/sha256\"", "sum \"crypto/sha256\"",
			"hmac.New(sha256.New, key)", "auth.New(sum.New, k)", "key, message", "k, data", "Write(message)", "Write(data)",
			"// RawTag", "// PRIVATE_COMMENT\n// RawTag").Replace(string(src)))
		g.goals[0].SHA = repair.Hash(src)
		s.Remote = func(context.Context, Grant) (Remote, error) { return goSourceRemote{remote, src}, nil }
	}

	const capNanos = 600_000_000
	var calls atomic.Int32
	var first atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var wire model.Request
		var got map[string]string
		decoder := json.NewDecoder(req.Body)
		decoder.DisallowUnknownFields()
		if req.Method != http.MethodPost || req.URL.Path != "/review" || req.Header.Get("Authorization") != "Bearer test-go-key" ||
			decoder.Decode(&wire) != nil || wire.Ceiling != capNanos || wire.Model != "go-local" || len(wire.Operation) != 64 ||
			wire.Operation != req.Header.Get("Idempotency-Key") || json.Unmarshal(wire.Context, &got) != nil {
			t.Error("invalid Go request envelope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		n := calls.Add(1)
		answer, want := reply.body, fields
		switch n {
		case 1:
			first.Store(wire.Operation)
			if !strings.Contains(wire.Instruction, "Go function body") {
				t.Error("expected a Go source request")
			}
		case 2:
			if first.Load() == wire.Operation || !strings.Contains(wire.Instruction, "CONTRACT_MATCH") {
				t.Error("contract must be checked separately")
			}
			want = map[string]string{"task": "verify-contract", "kind": "go-raw-tag", "algorithm": "hmac-sha256", "encoding": "raw", "program": "RAW|HMAC-SHA256"}
			answer = reply.verdict
		default:
			t.Error("unexpected additional model request")
		}
		if !maps.Equal(got, want) || strings.Contains(wire.Instruction, "wireTag") || strings.Contains(wire.Instruction, "PRIVATE_COMMENT") ||
			strings.Contains(wire.Instruction, "tag.go") || strings.Contains(wire.Instruction, "test-go-key") {
			t.Error("Go review exceeded the approved context")
		}
		if reply.fallback == n {
			w.Header().Set("X-Model-Fallback", "true")
		}
		var cost int64
		if reply.budget {
			cost = 500_000_000
		}
		if err := json.NewEncoder(w).Encode(model.Response{Operation: wire.Operation, Model: wire.Model, Note: answer, Charge: &cost}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	s.ModelClient = server.Client()
	s.C.Profiles = map[string]model.Profile{"managed": {
		Adapter: "metered", Name: "go-local", URL: server.URL + "/review",
		MaxCharge: capNanos, FallbackHeader: "X-Model-Fallback",
	}}
	return s, remote, g, st, &calls
}

func TestGoSourcePatchReview(t *testing.T) {
	for name, reply := range map[string]goSourceReply{
		"standard": {body: goSourceBody, verdict: model.ContractMatch},
		"aliases":  {aliases: true, body: "signer := auth.New(sum.New, k)\nsigner.Write(data)\nwireTag := signer.Sum(nil)\nreturn wireTag", verdict: model.ContractMatch},
	} {
		t.Run(name, func(t *testing.T) {
			s, r, g, st, calls := goSourceReview(t, reply)
			var validations int
			var files string
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				if calls.Load() != 2 || len(r.published) != validations || j.Runtime != "" || j.Profile() != worker.Profile || j.DigestBench != nil ||
					!j.TagBench || len(j.Files) != 2 || j.Regression != "TestCiphermendRawTag" {
					t.Fatal("wrong validation contract or sequencing")
				}
				src, err := os.ReadFile(filepath.Join(root, "tag.go"))
				if err != nil || repair.Hash(src) != g.goals[0].SHA {
					t.Fatal("lost baseline binding")
				}
				// Only the approved statements and unused encoding import may change.
				prefix, _, ok := strings.Cut(string(src), "\tmac :=")
				want := strings.Replace(prefix, "\t\"encoding/hex\"\n", "", 1) + "\t" + strings.ReplaceAll(reply.body, "\n", "\n\t") + "\n}\n"
				if !ok || string(j.Files["tag.go"]) != want {
					t.Fatal("source was replaced by a renderer or escaped its authorized scope")
				}
				test := string(j.Files["tag_ciphermend_test.go"])
				if !strings.Contains(test, j.Regression) || !strings.Contains(test, "RFC 4231") || !strings.Contains(test, "Hi There") || strings.Contains(test, "wireTag") {
					t.Fatal("worker regression must be independently generated")
				}
				files = repair.Digest(j.Files)
				validations++
				return passing(ctx, root, j)
			}
			for i := 1; i <= 2; i++ {
				if err := s.review(t.Context(), g, &st); err != nil || calls.Load() != 2 || len(r.published) != i || validations != i {
					t.Fatalf("expected two model calls and fresh validation each time: %d calls, %d validations, %d deliveries, %v", calls.Load(), validations, len(r.published), err)
				}
				p := r.published[i-1]
				rec := st.Records[p.Key]
				wantDigest := repair.Hash(p.Files["tag.go"])
				if !p.PrivateOnly || p.Ready || p.CoreApproved || p.Scope != "core-library" || rec.State != "investigation-draft" ||
					rec.Evidence != "suspected" || rec.ModelState != "source_accepted" || rec.ContractReview != "match" ||
					rec.ReportedModel != "go-local" || rec.RequestedModel != rec.ReportedModel || rec.Recommendation == nil ||
					rec.Recommendation.ModelRole != "wrote the Go function body for this repository" ||
					rec.Program != "GO-SHA256|"+wantDigest || !strings.Contains(p.Body, "Model-authored Go source SHA-256 `"+wantDigest+"`") ||
					rec.Validation == nil || !rec.Validation.Passed || rec.Validation.Files != nil ||
					rec.Core == nil || rec.Core.Subject.Files != files || rec.Release == nil || rec.Release.Status != "held" || rec.Release.FilesDigest != files ||
					repair.Digest(p.Files) != files || !strings.Contains(p.Body, "source_accepted") || !strings.Contains(p.Body, "not-run") ||
					!strings.Contains(p.Body, "64 B") || !strings.Contains(p.Body, "32 B") || i == 2 && p.ExpectedHead == "" {
					t.Fatal("accepted Go body escaped the core hold or lost its evidence binding")
				}
				data, err := json.Marshal(st)
				if err != nil || bytes.Contains(data, []byte("wireTag")) || strings.Contains(p.Body+p.ReleaseNotes, "wireTag") {
					t.Fatal("source leaked into status or PR metadata")
				}
			}
		})
	}
}

func TestGoSourcePatchRejectedBeforeValidation(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply goSourceReply
		calls int32
	}{
		{"typed answer", goSourceReply{body: "RAW|HMAC-SHA256"}, 1},
		{"unrelated effect", goSourceReply{body: "println(message)\n" + goSourceBody}, 1},
		{"changed argument", goSourceReply{body: strings.Replace(goSourceBody, "Write(message)", "Write(key)", 1)}, 1},
		{"decline", goSourceReply{body: "DEFER"}, 1},
		{"fallback", goSourceReply{body: goSourceBody, fallback: 1}, 1},
		{"budget", goSourceReply{body: goSourceBody, budget: true}, 1},
		{"review fallback", goSourceReply{body: goSourceBody, verdict: model.ContractMatch, fallback: 2}, 2},
		{"mismatch", goSourceReply{body: goSourceBody, verdict: model.ContractMismatch}, 2},
		{"review supplies source", goSourceReply{body: goSourceBody, verdict: goSourceBody}, 2},
		{"stale pin", goSourceReply{}, 0},
		{"unknown visibility", goSourceReply{}, 0},
		{"public", goSourceReply{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, g, st, calls := goSourceReview(t, tc.reply)
			switch tc.name {
			case "stale pin":
				g.goals[0].SHA = strings.Repeat("f", 64)
			case "unknown visibility":
				s.Remote = func(context.Context, Grant) (Remote, error) { return struct{ Remote }{r}, nil }
			case "public":
				s.Remote = func(context.Context, Grant) (Remote, error) { return &advisorySink{testRemote: r}, nil }
			}
			s.Run = func(context.Context, string, worker.Job) (worker.Result, error) {
				t.Fatal("rejected proposal reached worker")
				return worker.Result{}, nil
			}
			if err := s.review(t.Context(), g, &st); err != nil || calls.Load() != tc.calls || st.Deferred != tc.reply.budget || len(r.published) != 0 {
				t.Fatalf("unexpected rejection path: %d calls, deferred %v, status %s, err %v", calls.Load(), st.Deferred, st.Status, err)
			}
			if tc.reply.budget {
				period, err := (model.Ledger{DB: s.DB}).Status(g.ID, 1_000_000_000, time.Now())
				if err != nil || period.Spent != 500_000_000 || period.Reserved != 0 {
					t.Fatalf("incorrect source budget settlement: %+v, %v", period, err)
				}
			}
			for _, rec := range st.Records {
				if rec.Program != "" || rec.Validation != nil || rec.ModelState == "source_accepted" || rec.Release != nil && rec.Release.Status != "held" {
					t.Fatal("rejected source retained approval or validation")
				}
			}
		})
	}
}

func TestGoSourcePatchRejectsUnverifiedResults(t *testing.T) {
	for _, name := range []string{"source mutated", "oracle mutated", "missing regression", "wrong cost", "stale head"} {
		t.Run(name, func(t *testing.T) {
			s, r, g, st, calls := goSourceReview(t, goSourceReply{body: goSourceBody, verdict: model.ContractMatch})
			// A previously validated proposal must not skip validation on replay.
			dry := g
			dry.Publish = false
			if err := s.review(t.Context(), dry, &st); err != nil || calls.Load() != 2 || len(r.published) != 0 {
				t.Fatal("failed to populate the source cache", err)
			}
			ran := false
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				ran = true
				res, err := passing(ctx, root, j)
				switch name {
				case "source mutated":
					res.Files["tag.go"][0] ^= 1
				case "oracle mutated":
					res.Files["tag_ciphermend_test.go"][0] ^= 1
				case "missing regression":
					res.Regression = ""
				case "wrong cost":
					res.TagCosts.AfterBytes = 64
				case "stale head":
					r.head = strings.Repeat("7", 40)
				}
				return res, err
			}
			if err := s.review(t.Context(), g, &st); err == nil || !ran || calls.Load() != 2 || len(r.published) != 0 {
				t.Fatal("published unverified bytes or stale evidence")
			}
		})
	}
}

func TestGoSourcePatchBindsCoreEvidenceToActualFiles(t *testing.T) {
	s, r, g, st, calls := goSourceReview(t, goSourceReply{body: goSourceBody, verdict: model.ContractMatch})
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g.CoreVerifier = base64.StdEncoding.EncodeToString(pub)
	g.CoreEvidence = filepath.Join(t.TempDir(), "verification.json")
	if err := s.review(t.Context(), g, &st); err != nil || len(r.published) != 1 || r.published[0].Ready {
		t.Fatal("expected a held draft", err)
	}
	core := st.Records[r.published[0].Key].Core
	if core == nil {
		t.Fatal("missing core verification subject")
	}
	subject := core.Subject
	for i, match := range []bool{false, true, false} {
		now := time.Now().UTC()
		a := gates.Attestation{Subject: subject, Issued: now.Add(-time.Minute), Expires: now.Add(time.Hour),
			Checks: gates.Checks{KnownAnswer: "pass", Negative: "pass", Differential: "pass", ConstantTime: "pass", PatchReview: "pass"}}
		if !match {
			a.Subject.Files = strings.Repeat("e", 64)
		}
		b, err := json.Marshal([]gates.Entry{{Attestation: a, Signature: ed25519.Sign(priv, a.SigningBytes())}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(g.CoreEvidence, b, 0600); err != nil {
			t.Fatal(err)
		}
		if err := s.review(t.Context(), g, &st); err != nil || calls.Load() != 2 || len(r.published) != i+2 {
			t.Fatal("unexpected replay", err)
		}
		p := r.published[i+1]
		if p.Ready != match || p.CoreApproved != match || (st.Records[p.Key].Release.Status == "prepared") != match {
			t.Fatal("model or stale evidence overrode independent file approval")
		}
	}
}

func TestDockerGoSourcePatch(t *testing.T) {
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" {
		t.Skip("requires the pinned offline Go image")
	}
	s, r, g, st, calls := goSourceReview(t, goSourceReply{body: goSourceBody, verdict: model.ContractMatch})
	s.C.Image = "docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f"
	s.Run = worker.Run
	if err := s.review(t.Context(), g, &st); err != nil || calls.Load() != 2 || len(r.published) != 1 {
		t.Fatal("isolated Go source check failed", err)
	}
	p := r.published[0]
	rec := st.Records[p.Key]
	if p.Ready || p.CoreApproved || !bytes.Contains(p.Files["tag.go"], []byte("wireTag := signer.Sum(nil)")) ||
		rec.Validation == nil || !rec.Validation.Passed || rec.Validation.TagCosts == nil || rec.Validation.Regression != "TestCiphermendRawTag" ||
		rec.ModelState != "source_accepted" || rec.Release == nil || rec.Release.Status != "held" {
		t.Fatal("Go worker evidence or core hold missing")
	}
}
