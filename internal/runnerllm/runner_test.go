package runnerllm_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/runnerllm"
	bolt "go.etcd.io/bbolt"
)

const token = "runner-ephemeral-test-token"

func gateway(t *testing.T, handler http.HandlerFunc) model.Gateway {
	t.Helper()
	// Keep paths under the Unix socket length limit on macOS.
	dir, err := os.MkdirTemp("", "cm-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(dir) })
	socket := filepath.Join(dir, "test.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Error(err)
		}
	})
	db, err := bolt.Open(filepath.Join(t.TempDir(), "ledger"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return model.Gateway{Ledger: model.Ledger{DB: db}, Token: token, Profile: runnerllm.Profile(),
		Client: &http.Client{Transport: runnerllm.Transport(socket)}}
}

func completion(answer string) string {
	return fmt.Sprintf(`{"model":"Qwen3-4B-Q4_K_M","choices":[{"finish_reason":"stop","message":{"role":"assistant","content":%q}}],"usage":{"prompt_tokens":130,"completion_tokens":5,"total_tokens":135}}`, answer)
}

func digest(algorithm, encoding string) map[string]string {
	return map[string]string{"task": "digest-patch", "input": "uint8array", "algorithm": algorithm, "encoding": encoding}
}

func TestLocalDigestContractsAndReplay(t *testing.T) {
	var count atomic.Int32
	g := gateway(t, func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		body, err := io.ReadAll(r.Body)
		if err != nil || r.URL.Path != "/v1/chat/completions" || r.Method != "POST" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("Idempotency-Key") != "" ||
			bytes.Contains(body, []byte(token)) || bytes.Contains(body, []byte("operation_id")) {
			t.Error("unexpected endpoint or forwarded gateway data")
		}
		var payload struct {
			Model, Grammar string
			Messages       []struct{ Role, Content string }
			Max            int `json:"max_tokens"`
			Template       struct {
				Thinking *bool `json:"enable_thinking"`
			} `json:"chat_template_kwargs"`
		}
		if json.Unmarshal(body, &payload) != nil || payload.Model != "Qwen3-4B-Q4_K_M" ||
			len(payload.Messages) != 2 || payload.Messages[0].Role != "system" || payload.Messages[1].Role != "user" ||
			payload.Max != 48 || payload.Template.Thinking == nil || *payload.Template.Thinking {
			t.Error("unexpected inference options")
			return
		}
		question := payload.Messages[1].Content
		if strings.HasPrefix(question, "Compare") {
			if !strings.Contains(question, "Required: algorithm=") || !strings.Contains(question, "Proposed: algorithm=") ||
				payload.Grammar != `root ::= "CONTRACT_MATCH" | "CONTRACT_MISMATCH" | "DEFER"` {
				t.Error("unexpected contract comparison")
			}
			io.WriteString(w, completion(model.ContractMatch))
			return
		}
		var meta map[string]string
		if json.Unmarshal([]byte(question), &meta) != nil || len(meta) != 4 {
			t.Error("unexpected digest request")
		}
		suffix := strings.ToUpper(meta["algorithm"] + "|" + meta["encoding"])
		if payload.Grammar != fmt.Sprintf(`root ::= "VIEW|%s" | "VIEW|COPY|%s" | "DEFER"`, suffix, suffix) {
			t.Error("grammar permits a different contract")
		}
		io.WriteString(w, completion("VIEW|COPY|"+suffix))
	})
	limit := g.Profile.MaxCharge
	if _, err := g.Review(t.Context(), 1, limit-1, strings.Repeat("0", 64), digest("sha256", "hex")); !errors.Is(err, model.ErrDeferred) || count.Load() != 0 {
		t.Fatal("zero-cost runner skipped budget admission", err)
	}
	i := 0
	for _, alg := range []string{"sha256", "sha384", "sha512"} {
		for _, enc := range []string{"hex", "base64", "base64url"} {
			i++
			program := "VIEW|COPY|" + strings.ToUpper(alg+"|"+enc)
			for step, meta := range []map[string]string{
				digest(alg, enc),
				{"task": "verify-contract", "kind": "digest-patch", "algorithm": alg, "encoding": enc, "program": program},
			} {
				op := fmt.Sprintf("%064x", 2*i+step)
				want := []string{program, model.ContractMatch}[step]
				for range 2 {
					got, err := g.Review(t.Context(), 1, limit, op, meta)
					if err != nil || got.Operation != op || got.Charge == nil || *got.Charge != 0 || got.Note != want ||
						got.Model != g.Profile.Name || got.Investigation {
						t.Fatalf("unexpected receipt for %s %s: %+v, %v", alg, enc, got, err)
					}
				}
			}
		}
	}
	period, err := g.Ledger.Status(1, limit, time.Now())
	if err != nil || count.Load() != 18 || period.Spent != 0 || period.Reserved != 0 || period.Remaining != limit {
		t.Fatal("unexpected model calls or accounting", count.Load(), period, err)
	}
}

func TestRejectUnsupportedTasksBeforeSocket(t *testing.T) {
	g := gateway(t, func(w http.ResponseWriter, r *http.Request) { t.Error("unapproved task reached socket") })
	for i, meta := range []map[string]string{
		{"task": "go-raw-tag", "algorithm": "hmac-sha256", "encoding": "raw", "input": "bytes"},
		{"task": "verify-contract", "kind": "go-raw-tag", "algorithm": "hmac-sha256", "encoding": "raw", "program": "RAW|HMAC-SHA256"},
		{"task": "js-source-patch", "algorithm": "sha384", "encoding": "base64url", "input": "uint8array", "param": "input", "factory": "makeDigest", "expression": "makeDigest('sha384').update(new Uint8Array(input.buffer)).digest('base64url')"},
	} {
		if _, err := g.Review(t.Context(), 1, 10*g.Profile.MaxCharge, fmt.Sprintf("%064x", i), meta); !errors.Is(err, model.ErrPending) {
			t.Fatalf("expected a blocked local request for %s, got %v", meta["task"], err)
		}
	}
}

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRejectTamperedRequestsBeforeSocket(t *testing.T) {
	g := gateway(t, func(http.ResponseWriter, *http.Request) { t.Error("tampered request reached socket") })
	transport := g.Client.Transport
	modify := func(old, replacement string) func(*http.Request) {
		return func(r *http.Request) {
			body, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || !bytes.Contains(body, []byte(old)) {
				t.Error("missing test fixture", old)
			}
			body = bytes.Replace(body, []byte(old), []byte(replacement), 1)
			r.ContentLength = int64(len(body))
			r.Body = io.NopCloser(bytes.NewReader(body))
		}
	}
	for i, mutate := range []func(*http.Request){
		func(r *http.Request) { r.URL.Host = "example.invalid" },
		func(r *http.Request) { r.Header.Del("Authorization") },
		func(r *http.Request) { r.Header.Add("Idempotency-Key", "other") },
		func(r *http.Request) { r.Header.Set("Idempotency-Key", strings.Repeat("f", 64)) },
		func(r *http.Request) { r.ContentLength = 4097 },
		modify("10000000", "10000001"),
		modify("Qwen3", "Other"),
		modify(`"instruction":"`, `"instruction":"other `),
		modify(`"context":{`, `"context":{"source":"other",`),
		modify(`"context":{`, `"context":{"task":"other",`),
		modify(`"model":`, `"Model":"other","model":`),
	} {
		g.Client.Transport = transportFunc(func(r *http.Request) (*http.Response, error) {
			modified := r.Clone(r.Context())
			mutate(modified)
			return transport.RoundTrip(modified)
		})
		if _, err := g.Review(t.Context(), 1, 20*g.Profile.MaxCharge, fmt.Sprintf("%064x", i), digest("sha256", "hex")); !errors.Is(err, model.ErrPending) {
			t.Errorf("request %d: unexpected result %v", i, err)
		}
	}
}

func TestRejectMalformedCompletions(t *testing.T) {
	ok := completion("VIEW|SHA256|HEX")
	for name, bad := range map[string]string{
		"wrong model":            strings.Replace(ok, "Qwen3", "Other", 1),
		"duplicate field":        strings.Replace(ok, `"model":`, `"Model":"Other","model":`, 1),
		"fallback":               strings.Replace(ok, `"choices"`, `"fallback":true,"choices"`, 1),
		"tool":                   strings.Replace(ok, `"role":`, `"tool_calls":[{}],"role":`, 1),
		"refusal":                strings.Replace(ok, `"role":`, `"refusal":"blocked","role":`, 1),
		"wrong role":             strings.Replace(ok, "assistant", "user", 1),
		"truncated":              strings.Replace(ok, "stop", "length", 1),
		"wrong encoding":         completion("VIEW|SHA256|BASE64"),
		"unexpected text":        completion("VIEW|SHA256|HEX\n"),
		"invalid token counts":   strings.Replace(ok, "135", "136", 1),
		"too many prompt tokens": strings.NewReplacer("130", "1025", "135", "1030").Replace(ok),
		"too many output tokens": strings.NewReplacer(":5,", ":49,", ":135", ":179").Replace(ok),
		"oversized":              ok + strings.Repeat(" ", 16384),
		"extra JSON":             ok + "{}",
		"fallback header":        ok,
		"redirect":               ok,
	} {
		t.Run(name, func(t *testing.T) {
			var calls atomic.Int32
			g := gateway(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if name == "fallback header" {
					w.Header().Set("X-Model-Fallback", "other")
				}
				if name == "redirect" {
					w.Header().Set("Location", "/other")
					w.WriteHeader(307)
				}
				io.WriteString(w, bad)
			})
			got, err := g.Review(t.Context(), 1, g.Profile.MaxCharge, strings.Repeat("a", 64), digest("sha256", "hex"))
			if calls.Load() != 1 || !errors.Is(err, model.ErrPending) || got.Note != "" {
				t.Fatal("unexpected decision or redirect", calls.Load(), got, err)
			}
		})
	}
}
