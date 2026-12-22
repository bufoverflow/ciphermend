package controller

import (
	"bytes"
	"context"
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

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

const sourceProposal = "const rolling = makeDigest('sha384');\nrolling.update(input);\nreturn rolling.digest('base64url');"

type sourceReplies struct {
	body, verdict, factory, param string
	copied, fallback, budget      bool
	language, algorithm, output   string
}

// Use a real TLS endpoint and the controller ledger. The first request may
// contain only the normalized expression. The second must be source-free.
func installSourceModel(t *testing.T, s *Service, replies sourceReplies) *atomic.Int32 {
	t.Helper()
	const ceiling = 600_000_000
	var calls atomic.Int32
	var first atomic.Value
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var wire model.Request
		var fields map[string]string
		decoder := json.NewDecoder(req.Body)
		decoder.DisallowUnknownFields()
		if req.Method != http.MethodPost || req.URL.Path != "/review" || req.Header.Get("Authorization") != "Bearer test-key" ||
			decoder.Decode(&wire) != nil || json.Unmarshal(wire.Context, &fields) != nil || wire.Ceiling != ceiling ||
			wire.Model != "local-1" || len(wire.Operation) != 64 || req.Header.Get("Idempotency-Key") != wire.Operation {
			t.Error("invalid request envelope")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body := replies.body
		factory, param := replies.factory, replies.param
		if factory == "" {
			factory, param = "makeDigest", "input"
		}
		want := map[string]string{
			"task": "js-source-patch", "input": "uint8array", "algorithm": "sha384", "encoding": "base64url",
			"factory": factory, "param": param,
			"expression": factory + "('sha384').update(new Uint8Array(" + param + ".buffer)).digest('base64url')",
		}
		if replies.language == "python" {
			want = map[string]string{
				"task": "python-source-patch", "input": "memoryview", "algorithm": replies.algorithm, "encoding": "hex",
				"factory": replies.factory, "param": replies.param,
			}
		} else if replies.language != "" {
			want = map[string]string{
				"task": "ts-source-patch", "input": "uint8array", "algorithm": replies.algorithm, "encoding": "hex",
				"language": replies.language, "param": replies.param, "output": replies.output,
			}
		}
		switch calls.Add(1) {
		case 1:
			first.Store(wire.Operation)
			if replies.fallback {
				w.Header().Set("X-Model-Fallback", "true")
			}
		case 2:
			program := "VIEW|"
			if replies.copied {
				program += "COPY|"
			}
			program += strings.ToUpper(want["algorithm"] + "|" + want["encoding"])
			want = map[string]string{"task": "verify-contract", "kind": "digest-patch", "algorithm": want["algorithm"], "encoding": want["encoding"], "program": program}
			if wire.Operation == first.Load() || !strings.Contains(wire.Instruction, "CONTRACT_MATCH") {
				t.Error("contract review reused generation request")
			}
			body = replies.verdict
		default:
			t.Error("unexpected model request")
		}
		if !maps.Equal(fields, want) || strings.Contains(wire.Instruction, "rolling") ||
			strings.Contains(wire.Instruction, "checksum.mjs") || strings.Contains(wire.Instruction, "test-key") {
			t.Error("model context exceeded the authorized fields")
		}
		var charge int64
		if replies.budget {
			charge = 500_000_000 // Too little remains for the contract review quote.
		}
		if err := json.NewEncoder(w).Encode(model.Response{Operation: wire.Operation, Model: wire.Model, Charge: &charge, Note: body}); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(server.Close)
	s.ModelClient = server.Client()
	s.C.Profiles = map[string]model.Profile{"managed": {
		Name: "local-1", Adapter: "metered", URL: server.URL + "/review", MaxCharge: ceiling, FallbackHeader: "X-Model-Fallback",
	}}
	return &calls
}

func TestSourcePatchReview(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replies sourceReplies
	}{
		{"direct", sourceReplies{body: sourceProposal, verdict: model.ContractMatch}},
		{"repository aliases", sourceReplies{
			factory: "hashBytes", param: "payload", copied: true, verdict: model.ContractMatch,
			body: "const rolling = new Uint8Array(payload);\nreturn hashBytes('sha384').update(rolling).digest('base64url');",
		}},
		{"stale head", sourceReplies{body: sourceProposal, verdict: model.ContractMatch}},
		{"worker mutates bytes", sourceReplies{body: sourceProposal, verdict: model.ContractMatch}},
		{"missing regression", sourceReplies{body: sourceProposal, verdict: model.ContractMatch}},
		{"wrong benchmark", sourceReplies{body: sourceProposal, verdict: model.ContractMatch}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, remote, g, st := generationReview(t)
			g.goals[0].Kind = "js-source-patch"
			src := g.goals[0].Path
			if tc.name == "repository aliases" {
				repo, err := s.Remote(t.Context(), g)
				if err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(repo.(*jsRemote).fixture, src)
				data, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				// Sibling functions and comments must survive the splice, but
				// neither is authorized for inference.
				data = []byte(strings.NewReplacer("makeDigest", "hashBytes", "input", "payload",
					"// Hash", "export function unrelated() { return 42 }\n\n// Hash").Replace(string(data)))
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				g.goals[0].SHA = repair.Hash(data)
			}
			calls := installSourceModel(t, s, tc.replies)
			run := s.Run
			var validated string
			var validations int
			s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
				if calls.Load() != 2 || len(remote.published) != validations || j.Runtime != "node" || j.Regression != "TestDigestContract" ||
					j.DigestBench == nil || j.DigestBench.Copy != tc.replies.copied || len(j.Files) != 2 || j.TestPath != "checksum.ciphermend.mjs" {
					t.Fatal("worker received a different or unapproved contract")
				}
				original, err := os.ReadFile(filepath.Join(root, src))
				if err != nil || repair.Hash(original) != g.goals[0].SHA {
					t.Fatal("worker baseline does not match the approved source")
				}
				open, close := bytes.LastIndexByte(original, '{'), bytes.LastIndexByte(original, '}')
				if open < 0 || close <= open || !bytes.HasPrefix(j.Files[src], original[:open+1]) || !bytes.HasSuffix(j.Files[src], original[close:]) {
					t.Fatal("changes outside the approved function body")
				}
				for _, line := range strings.Split(tc.replies.body, "\n") {
					if !bytes.Contains(j.Files[src], []byte(line)) {
						t.Fatal("proposal was silently replaced")
					}
				}
				test := string(j.Files[j.TestPath])
				if strings.Contains(test, "rolling") || !strings.Contains(test, j.Regression) || !strings.Contains(test, "subarray") {
					t.Fatal("expected a controller-owned regression")
				}
				validations++
				validated = repair.Digest(j.Files)
				res, err := run(ctx, root, j)
				v := worker.OperationCost{NS: 100000, CPU: 100}
				samples := []worker.OperationCost{v, v, v}
				res.DigestCosts = &worker.DigestCosts{DigestBenchmark: *j.DigestBench, Toolchain: res.Toolchain, BeforeBytes: 64, AfterBytes: 64, Cases: []worker.DigestCase{
					{ViewBytes: 1024, BackingBytes: 2048, Batch: 1024, Before: samples, After: samples},
					{ViewBytes: 1 << 20, BackingBytes: 2 << 20, Batch: 8, Before: samples, After: samples},
				}}
				switch tc.name {
				case "worker mutates bytes":
					res.Files[src][0] ^= 1
				case "missing regression":
					res.Regression = ""
				case "wrong benchmark":
					res.DigestCosts.Copy = !j.DigestBench.Copy
				case "stale head":
					remote.head = strings.Repeat("9", 40)
				}
				return res, err
			}
			for i := 1; i <= 2; i++ {
				err := s.review(t.Context(), g, &st)
				if calls.Load() != 2 || validations != i || len(st.Records) != 1 {
					t.Fatalf("expected two model calls and fresh validation on every review, calls %d worker runs %d err %v", calls.Load(), validations, err)
				}
				if tc.name != "direct" && tc.name != "repository aliases" {
					if err == nil || len(remote.published) != 0 {
						t.Fatal("published with stale or unverified evidence")
					}
					return
				}
				if err != nil || len(remote.published) != i {
					t.Fatalf("publication failed: %v", err)
				}
				p := remote.published[i-1]
				rec := st.Records[p.Key]
				if !p.Ready || !p.PrivateOnly || repair.Digest(p.Files) != validated || rec.Release == nil || rec.Release.FilesDigest != validated ||
					rec.Program != "JS-SHA256|"+repair.Hash(p.Files[src]) || rec.ModelState != "source_accepted" || rec.ContractReview != "match" ||
					rec.Validation == nil || !rec.Validation.Passed || rec.Validation.Files != nil || rec.Evidence != "fix-validated" ||
					!strings.Contains(p.Body, "source_accepted") || !strings.Contains(p.Body, "Compute & Storage Impact Diff") {
					t.Fatal("publication does not bind the accepted proposal to validated bytes and evidence")
				}
				state, err := json.Marshal(st)
				if err != nil || bytes.Contains(state, []byte("rolling")) || strings.Contains(p.Body+p.ReleaseNotes, "rolling") {
					t.Fatal("raw model output leaked into status or publication metadata")
				}
			}
			// A cached decision on unchanged source cannot replace fresh evidence.
			// The original worker double supplies no required digest measurements.
			s.Run = run
			if err := s.review(t.Context(), g, &st); err == nil || calls.Load() != 2 ||
				len(remote.published) != 2 || len(remote.invalidated) != 1 || remote.invalidated[0] != 35 {
				t.Fatal("failed revalidation left the previous ready decision intact")
			}
		})
	}
}

func TestSourcePatchRejectedBeforeWorker(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replies sourceReplies
		calls   int32
	}{
		{"side effect", sourceReplies{body: "process.exit(); " + sourceProposal}, 1},
		{"wrong view", sourceReplies{body: strings.Replace(sourceProposal, "update(input)", "update(input.buffer)", 1)}, 1},
		{"typed fallback", sourceReplies{body: "VIEW|SHA384|BASE64URL"}, 1},
		{"declined", sourceReplies{body: "DEFER"}, 1},
		{"rerouted", sourceReplies{body: sourceProposal, fallback: true}, 1},
		{"budget", sourceReplies{body: sourceProposal, budget: true}, 1},
		{"contract mismatch", sourceReplies{body: sourceProposal, verdict: model.ContractMismatch}, 2},
		{"contract refusal", sourceReplies{body: sourceProposal, verdict: model.DeferContract}, 2},
		{"contract supplies replacement", sourceReplies{body: sourceProposal, verdict: sourceProposal}, 2},
		{"pin changed", sourceReplies{}, 0},
		{"visibility unknown", sourceReplies{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, remote, g, st := generationReview(t)
			g.goals[0].Kind = "js-source-patch"
			switch tc.name {
			case "pin changed":
				g.goals[0].SHA = strings.Repeat("0", 64)
			case "visibility unknown":
				get := s.Remote
				s.Remote = func(ctx context.Context, g Grant) (Remote, error) {
					r, err := get(ctx, g)
					return struct{ Remote }{r}, err
				}
			}
			calls := installSourceModel(t, s, tc.replies)
			s.Run = func(context.Context, string, worker.Job) (worker.Result, error) {
				t.Fatal("disallowed proposal reached the worker")
				return worker.Result{}, nil
			}
			if err := s.review(t.Context(), g, &st); err != nil || len(remote.published) != 0 || calls.Load() != tc.calls || st.Deferred != tc.replies.budget {
				t.Fatalf("rejection failed: status %s calls %d err %v", st.Status, calls.Load(), err)
			}
			if tc.calls > 0 && len(st.Records) != 1 {
				t.Fatal("missing rejected record")
			}
			for _, rec := range st.Records {
				if rec.Program != "" || rec.Validation != nil || rec.ModelState == "source_accepted" || rec.Release != nil && rec.Release.Status != "held" {
					t.Fatal("invalid response retained an approved program, validation, or release")
				}
			}
			if tc.replies.budget {
				period, err := (model.Ledger{DB: s.DB}).Status(g.ID, 1_000_000_000, time.Now())
				if err != nil || period.Spent != 500_000_000 || period.Reserved != 0 {
					t.Fatalf("incorrect budget settlement: %+v, %v", period, err)
				}
			}
		})
	}
}

func TestDockerSourcePatch(t *testing.T) {
	image := os.Getenv("CIPHERMEND_JS_IMAGE")
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" || image == "" {
		t.Skip("requires the pinned JS image")
	}
	s, remote, g, st := generationReview(t)
	g.goals[0].Kind = repair.JSSourcePatch
	s.C.JSImage, s.Run = image, worker.Run
	calls := installSourceModel(t, s, sourceReplies{body: sourceProposal, verdict: model.ContractMatch})
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 2 || len(remote.published) != 1 || !remote.published[0].Ready ||
		!bytes.Contains(remote.published[0].Files["checksum.mjs"], []byte("rolling.update(input)")) {
		t.Fatal("expected the original source proposal after isolated validation")
	}
	rec := st.Records[remote.published[0].Key]
	if rec.Validation == nil || !rec.Validation.Passed || rec.Validation.DigestCosts == nil ||
		rec.Validation.Regression != "TestDigestContract" || rec.ModelState != "source_accepted" {
		t.Fatal("incomplete Docker evidence")
	}
}
