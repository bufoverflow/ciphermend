package controller

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type memoryStore struct {
	parent string
	head   string
	value  []byte
	writes int
	failAt int
}

func (m *memoryStore) ReadCheckpoint(context.Context) (forge.Checkpoint, error) {
	return forge.Checkpoint{Head: m.head, Parent: m.parent, Data: m.value}, nil
}
func (m *memoryStore) SaveCheckpoint(_ context.Context, parent string, payload []byte) (string, error) {
	m.writes++
	if parent != m.head || m.failAt == m.writes {
		return "", forge.ErrStale
	}
	m.parent = parent
	m.head = fmt.Sprintf("%040x", m.writes)
	m.value = bytes.Clone(payload)
	return m.head, nil
}
func reviewKeyForTest() string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{42}, 32))
}

func nativeVars() map[string]string {
	return map[string]string{"GITHUB_REPOSITORY": "example/demo", "GITHUB_ACTIONS": "true", "GITHUB_REPOSITORY_ID": "1", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_SHA": strings.Repeat("b", 40), "CIPHERMEND_JS_IMAGE": "localhost/ciphermend-js@sha256:" + strings.Repeat("a", 64), "CIPHERMEND_PROVIDER": "openai", "CIPHERMEND_MONTHLY_USD": "1.00", "CIPHERMEND_MODEL_KEY": "test-provider-key", "CIPHERMEND_REVIEW_KEY": reviewKeyForTest()}
}

func TestActionsInputs(t *testing.T) {
	for k, v := range map[string]string{"GITHUB_REPOSITORY_ID": "0", "GITHUB_ACTIONS": "false", "GITHUB_SHA": "main", "GITHUB_SERVER_URL": "https://example.test", "GITHUB_EVENT_NAME": "pull_request_target", "CIPHERMEND_JS_IMAGE": "somewhere:latest", "CIPHERMEND_MONTHLY_USD": "1e9", "CIPHERMEND_PROVIDER": "custom", "CIPHERMEND_MODEL_KEY": ""} {
		env := nativeVars()
		env[k] = v
		if _, err := actionsService(func(k string) string { return env[k] }); err == nil {
			t.Errorf("accepted %s", k)
		}
	}
	for _, changes := range []map[string]string{
		{"GITHUB_EVENT_NAME": "schedule", "CIPHERMEND_INITIALIZE": "true"},
		{"CIPHERMEND_PROVIDER": "offline", "CIPHERMEND_MONTHLY_USD": "0.00"},
		{"CIPHERMEND_MODEL_KEY": reviewKeyForTest()},
		{"CIPHERMEND_PROVIDER": "runner-qwen", "RUNNER_TEMP": "/tmp", "CIPHERMEND_OSV": "true"},
		{"CIPHERMEND_MONTHLY_USD": "0.00"},
	} {
		env := nativeVars()
		maps.Copy(env, changes)
		if _, err := actionsService(func(k string) string { return env[k] }); err == nil {
			t.Fatal("accepted invalid enrollment")
		}
	}
	for _, changes := range []map[string]string{
		{"CIPHERMEND_PROVIDER": "runner-qwen", "RUNNER_TEMP": "/tmp"},
		{"CIPHERMEND_PROVIDER": "offline", "CIPHERMEND_MONTHLY_USD": "0.00", "CIPHERMEND_MODEL_KEY": ""},
		{"CIPHERMEND_PROVIDER": "anthropic", "CIPHERMEND_OSV": "true"},
	} {
		env := nativeVars()
		maps.Copy(env, changes)
		if _, err := actionsService(func(k string) string { return env[k] }); err != nil {
			t.Fatal(err)
		}
	}
}

type reviewTransport func(*http.Request) (*http.Response, error)

func (f reviewTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestActionsReviewDurableModelAndPR(t *testing.T) {
	for _, scenario := range []string{"replay", "failed checkpoint", "exact head", "over ceiling", "drafts disabled", "ambiguous provider"} {
		t.Run(scenario, func(t *testing.T) {
			env := nativeVars()
			t.Setenv("CIPHERMEND_MODEL_KEY", env["CIPHERMEND_MODEL_KEY"])
			root := t.TempDir()
			if err := os.CopyFS(root, os.DirFS("../../examples/generation")); err != nil {
				t.Fatal(err)
			}
			cfg := "version: 1\nupdates: [{directory: '/'}]\nmodel: {profile: openai}\nbudget: {monthly_usd: '1.00'}\nvalidation: {javascript: node}\n"
			if scenario == "over ceiling" {
				cfg = strings.Replace(cfg, "1.00", "1.01", 1)
			}
			if scenario == "drafts disabled" {
				cfg += "pull_requests: {investigation_drafts: false}\n"
			}
			if err := os.WriteFile(filepath.Join(root, config.Path), []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			base, r, _ := jsReview(t, root, "")
			if scenario == "exact head" {
				env["GITHUB_SHA"] = strings.Repeat("a", 40)
			}
			store := new(memoryStore)
			if scenario == "failed checkpoint" {
				store.failAt = 2
			}
			calls := 0
			run := func(initialize bool) (string, error) {
				s, err := actionsService(func(k string) string { return env[k] })
				if err != nil {
					t.Fatal(err)
				}
				cp, err := openCheckpoint(t.Context(), store, t.TempDir(), 1, reviewKeyForTest(), initialize)
				if err != nil {
					t.Fatal(err)
				}
				defer cp.db.Close()
				s.Remote = base.Remote
				s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
					result, e := base.Run(ctx, root, j)
					costs := []worker.OperationCost{{NS: 100000, CPU: 100}, {NS: 100000, CPU: 100}, {NS: 100000, CPU: 100}}
					result.DigestCosts = &worker.DigestCosts{DigestBenchmark: *j.DigestBench, Toolchain: result.Toolchain, BeforeBytes: 64, AfterBytes: 64, Cases: []worker.DigestCase{
						{ViewBytes: 1024, BackingBytes: 2048, Batch: 1024, Before: costs, After: costs},
						{ViewBytes: 1048576, BackingBytes: 2097152, Batch: 8, Before: costs, After: costs},
					}}
					return result, e
				}
				s.ModelClient = &http.Client{Transport: reviewTransport(func(req *http.Request) (*http.Response, error) {
					calls++
					// Simulate a second job restoring only what is durable at the network boundary.
					restored, e := openCheckpoint(t.Context(), store, t.TempDir(), 1, reviewKeyForTest(), false)
					if e != nil {
						t.Fatal(e)
					}
					defer restored.db.Close()
					period, e := (model.Ledger{DB: restored.db}).Status(1, 1e9, time.Now())
					if e != nil || period.Reserved != s.C.Profiles["openai"].MaxCharge {
						t.Fatal("no durable reservation", period, e)
					}
					b, e := io.ReadAll(req.Body)
					if e != nil || bytes.Contains(b, []byte("checksum")) || req.Header.Get("Authorization") != "Bearer test-provider-key" {
						t.Fatal("unexpected model payload")
					}
					if scenario == "ambiguous provider" {
						return nil, errors.New("lost network")
					}
					verdict := "VIEW|COPY|SHA384|BASE64URL"
					if calls == 2 {
						verdict = "CONTRACT_MATCH"
					}
					reply := fmt.Sprintf(`{"id":"chatcmpl-%d","model":"gpt-5.4-mini-2026-03-17","service_tier":"default","usage":{"prompt_tokens":100,"completion_tokens":8,"total_tokens":108},"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":%q}}]}`, calls, verdict)
					return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
				})}
				var out bytes.Buffer
				e := s.runActions(t.Context(), cp, &out)
				if strings.Contains(out.String(), "test-provider-key") || bytes.Contains(store.value, []byte("checksum")) {
					t.Fatal("checkpoint or summary exposed data")
				}
				return out.String(), e
			}
			out, err := run(true)
			switch scenario {
			case "replay":
				if err != nil || len(r.published) != 1 || r.published[0].Ready || !strings.Contains(r.published[0].Body, "inferred") || !strings.Contains(out, "charged $0.000222000") {
					t.Fatal(out, err, calls)
				}
				out, err = run(false)
				if err != nil || calls != 2 || len(r.published) != 2 || r.published[1].ExpectedHead == "" || !strings.Contains(out, "charged $0.000222000") {
					t.Fatal("replay did not restore model and delivery", out, err, calls)
				}
				for _, key := range []string{"invalid", base64.StdEncoding.EncodeToString(make([]byte, 32))} {
					if _, e := openCheckpoint(t.Context(), store, t.TempDir(), 1, key, true); e == nil {
						t.Fatal("reinitialized encrypted ledger")
					}
				}
				if _, e := openCheckpoint(t.Context(), store, t.TempDir(), 2, reviewKeyForTest(), true); e == nil {
					t.Fatal("cross-repository ledger")
				}
				parent := store.parent
				store.parent = strings.Repeat("a", 40)
				if _, e := openCheckpoint(t.Context(), store, t.TempDir(), 1, reviewKeyForTest(), true); e == nil {
					t.Fatal("checkpoint replayed on a different parent")
				}
				store.parent = parent
				store.value[3] ^= 1
				if _, e := openCheckpoint(t.Context(), store, t.TempDir(), 1, reviewKeyForTest(), true); e == nil {
					t.Fatal("tamper accepted")
				}
			case "drafts disabled":
				if err != nil || calls != 2 || len(r.published) != 0 {
					t.Fatal(out, err, calls)
				}
			case "ambiguous provider":
				if err == nil || calls != 1 {
					t.Fatal(out, err, calls)
				}
				if _, e := run(false); e == nil || calls != 1 || len(r.published) != 0 {
					t.Fatal("ambiguous request was retried")
				}
			default:
				if err == nil || calls != 0 || len(r.published) != 0 {
					t.Fatal(out, err, calls)
				}
			}
		})
	}
	if _, err := openCheckpoint(t.Context(), new(memoryStore), t.TempDir(), 1, reviewKeyForTest(), false); err == nil {
		t.Fatal("missing ledger reset on schedule")
	}
}
