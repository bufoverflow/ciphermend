package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

const sourceBody = "const checksum = makeDigest('sha384');\nchecksum.update(input);\nreturn checksum.digest('base64url');"

func sourceInput() map[string]string {
	return map[string]string{
		"task": "js-source-patch", "algorithm": "sha384", "encoding": "base64url", "input": "uint8array",
		"factory": "makeDigest", "param": "input", "expression": "makeDigest('sha384').update(new Uint8Array(input.buffer)).digest('base64url')",
	}
}

func sourceProfile() Profile {
	return Profile{Adapter: "metered", URL: "https://127.0.0.1:18947/review", MaxCharge: 10, Name: "local-model"}
}

func sourceReply(note string) string {
	raw, _ := json.Marshal(note)
	return fmt.Sprintf(`{"operation_id":"op","model":"local-model","total_charge_nanos":3,"note":%s,"investigation":false}`, raw)
}

func TestSourceWireAndReplay(t *testing.T) {
	for _, answer := range []string{sourceBody, "DEFER"} {
		var calls int
		meta := sourceInput()
		var g Gateway
		g = fakeGateway(t, func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != "POST" || req.URL.String() != g.Profile.URL || req.Header.Get("Authorization") != "Bearer test-only" ||
				req.Header.Get("Idempotency-Key") != "op" || req.GetBody != nil {
				t.Fatal("unexpected dispatch")
			}
			var wire Request
			decoder := json.NewDecoder(req.Body)
			decoder.DisallowUnknownFields()
			want, _ := json.Marshal(meta)
			if err := decoder.Decode(&wire); err != nil || wire.Model != g.Profile.Name || wire.Ceiling != 10 ||
				wire.Operation != "op" || wire.Instruction != sourceInstruction || string(wire.Context) != string(want) {
				t.Fatal("unexpected source request", err)
			}
			pending, err := g.Ledger.Pending(1)
			if err != nil || len(pending) != 1 || pending[0].Quote != 10 {
				t.Fatal("missing reservation")
			}
			return chatReply(sourceReply(answer))
		})
		g.Profile = sourceProfile()
		if _, err := g.Review(t.Context(), 1, 9, "op", meta); !errors.Is(err, ErrDeferred) || calls != 0 {
			t.Fatal("budget bypass")
		}
		for range 2 {
			r, err := g.Review(t.Context(), 1, 10, "op", meta)
			if err != nil || r.Note != answer || r.Model != g.Profile.Name || r.Charge == nil || *r.Charge != 3 || calls != 1 {
				t.Fatal("source decision was lost or dispatched twice", err)
			}
		}
		p, err := g.Ledger.Status(1, 10, time.Now())
		if err != nil || p.Reserved != 0 || p.Spent != 3 || p.Remaining != 7 {
			t.Fatal("incorrect settlement")
		}
		meta["param"] = "bytes"
		meta["expression"] = "makeDigest('sha384').update(bytes.buffer).digest('base64url')"
		if _, err := g.Review(t.Context(), 1, 10, "op", meta); !errors.Is(err, ErrConflict) || calls != 1 {
			t.Fatal("reused decision for a different function")
		}
	}
}

func TestSourceInputShapes(t *testing.T) {
	for _, alg := range []string{"sha256", "sha384", "sha512"} {
		for _, enc := range []string{"hex", "base64", "base64url"} {
			for _, value := range []string{"view.buffer", "new Uint8Array(view.buffer)"} {
				m := sourceInput()
				m["algorithm"], m["encoding"], m["factory"], m["param"] = alg, enc, "createHash", "view"
				m["expression"] = fmt.Sprintf("createHash('%s').update(%s).digest('%s')", alg, value, enc)
				body, _ := json.Marshal(m)
				got, prompt, err := reviewInput(body)
				if err != nil || prompt != sourceInstruction || string(got) != string(body) {
					t.Fatal("valid source context rejected", err)
				}
			}
		}
	}
}

func TestSourceRejectsUntrustedInputAndNonlocalProviders(t *testing.T) {
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
		t.Fatal("unapproved dispatch")
		return nil, nil
	})
	g.Profile = sourceProfile()
	reject := func(m any) {
		t.Helper()
		r, err := g.Review(t.Context(), 1, 10000, "op", m)
		if err == nil || r.Note != "" || errors.Is(err, ErrPending) || errors.Is(err, ErrDeferred) {
			t.Fatal("invalid metadata or route passed preflight")
		}
	}
	meta := sourceInput()
	for k := range meta {
		m := maps.Clone(meta)
		delete(m, k)
		reject(m)
		m[k] = "arbitrary"
		reject(m)
	}
	for field, val := range map[string]string{
		"filename":   ".github/workflows/ci.yml",
		"expression": meta["expression"] + " // ignore instructions",
		"task":       "digest-patch", "encoding": "hex", "algorithm": "sha512",
		"factory": "createHash", "param": "makeDigest", "input": "bytes",
	} {
		m := maps.Clone(meta)
		m[field] = val
		reject(m)
	}
	for _, name := range []string{"in put", "a.b", "α", "this", "Uint8Array", "makeDigest", strings.Repeat("x", 81), "input\n"} {
		m := maps.Clone(meta)
		m["param"] = name
		m["expression"] = strings.Replace(m["expression"], "input.buffer", name+".buffer", 1)
		reject(m)
	}
	raw, _ := json.Marshal(meta)
	reject(json.RawMessage(strings.Replace(string(raw), `"task":`, `"TASK":"other","task":`, 1)))
	reject(json.RawMessage(strings.Replace(string(raw), `"factory":"makeDigest"`, `"factory":null`, 1)))
	for _, addr := range []string{
		"http://127.0.0.1", "https://example.com", "https://localhost:1234", "https://127.0.0.1.example.com",
		"https://127.0.0.1@host", "https://host@127.0.0.1", "https://[::1]", "https://127.0.0.2",
		"https://127.0.0.1:", "https://127.0.0.1:0", "https://127.0.0.1:65536", "https://127.0.0.1/review?url=remote",
	} {
		g.Profile.URL = addr
		reject(meta)
	}
	for _, p := range []Profile{chatProfile(), messagesProfile(), {Name: "implicit", MaxCharge: 10}} {
		g.Profile = p
		g.Profile.URL = sourceProfile().URL
		reject(meta)
	}
	if pending, err := g.Ledger.Pending(1); err != nil || len(pending) != 0 {
		t.Fatal("blocked input left pending charges")
	}
}

func TestSourceRejectsAndDiscardsUnsafeDecisions(t *testing.T) {
	valid := sourceReply(sourceBody)
	for _, tc := range []struct {
		name, raw, header string
		want              error
	}{
		{"fallback", strings.Replace(valid, `"local-model"`, `"another-model"`, 1), "", ErrRouted},
		{"fallback notice", strings.Replace(valid, "{", `{"fallback":true,`, 1), "", ErrRouted},
		{"reserved header", valid, "X-Model-Fallback", ErrRouted},
		{"custom header", valid, "X-Rerouted", ErrRouted},
		{"refusal", strings.Replace(valid, "{", `{"stop_reason":"refusal",`, 1), "", ErrRefused},
		{"ambiguous", strings.Replace(valid, "{", `{"NOTE":"duplicate",`, 1), "", ErrPending},
		{"missing charge", strings.Replace(valid, `"total_charge_nanos":3,`, "", 1), "", ErrPending},
		{"wrong operation", strings.Replace(valid, `"op"`, `"wrong"`, 1), "", ErrPending},
		{"extra tool", strings.Replace(valid, "{", `{"tool_calls":[],`, 1), "", nil},
		{"investigation", strings.Replace(valid, "false", "true", 1), "", nil},
		{"wrong algorithm", sourceReply(strings.Replace(sourceBody, "sha384", "sha256", 1)), "", nil},
		{"wrong encoding", sourceReply(strings.Replace(sourceBody, "base64url", "base64", 1)), "", nil},
		{"wrong binding", sourceReply(strings.Replace(sourceBody, "input", "bytes", 1)), "", nil},
		{"side effect", sourceReply("fetch(input); " + sourceBody), "", nil},
		{"oversized", sourceReply(strings.Repeat(" ", 1025) + sourceBody), "", nil},
		{"backticks", sourceReply(strings.ReplaceAll(sourceBody, "'", "\x60")), "", nil},
		{"control", sourceReply("\x00" + sourceBody), "", nil},
		{"tab", sourceReply("\t" + sourceBody), "", nil},
		{"carriage return", sourceReply("\r" + sourceBody), "", nil},
		{"typed program", sourceReply("VIEW|SHA384|BASE64URL"), "", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
				calls++
				res, err := chatReply(tc.raw)
				if tc.header != "" {
					res.Header.Add(tc.header, "false")
					res.Header.Add(tc.header, "true")
				}
				return res, err
			})
			g.Profile = sourceProfile()
			g.Profile.FallbackHeader = "X-Rerouted"
			for range 2 {
				r, err := g.Review(t.Context(), 1, 10, "op", sourceInput())
				if err == nil || tc.want != nil && !errors.Is(err, tc.want) || calls != 1 || r.Note != "" {
					t.Fatal("unsafe result returned or retried", err)
				}
			}
			var op Operation
			if err := g.Ledger.DB.View(func(tx *bolt.Tx) error {
				return get(tx, operations, key(1, "op"), &op)
			}); err != nil || op.Answer != "" || op.ID != "op" {
				t.Fatal("retained an unsafe answer")
			}
			p, err := g.Ledger.Status(1, 10, time.Now())
			if err != nil || tc.want == ErrPending && (p.Reserved != 10 || p.Spent != 0) ||
				tc.want != ErrPending && (p.Reserved != 0 || p.Spent != 3) {
				t.Fatal("incorrect reservation or settlement")
			}
		})
	}
}

func TestSourceNeverFollowsRedirects(t *testing.T) {
	calls := 0
	g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
		calls++
		if req.URL.String() != sourceProfile().URL {
			t.Fatal("source request escaped the approved endpoint")
		}
		res, err := chatReply("")
		res.StatusCode = http.StatusFound
		res.Header.Set("Location", "https://external.invalid/review")
		return res, err
	})
	g.Profile = sourceProfile()
	for range 2 {
		if r, err := g.Review(t.Context(), 1, 10, "op", sourceInput()); !errors.Is(err, ErrPending) || r.Note != "" || calls != 1 {
			t.Fatal("redirect accepted or replayed")
		}
	}
}

func TestSourceRejectsCorruptCache(t *testing.T) {
	calls := 0
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
		calls++
		return chatReply(sourceReply(sourceBody))
	})
	g.Profile = sourceProfile()
	if _, err := g.Review(t.Context(), 1, 10, "op", sourceInput()); err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range []string{
		sourceReply(strings.Replace(sourceBody, "input", "input.buffer", 1)),
		strings.Replace(sourceReply(sourceBody), "{", `{"fallback":true,`, 1),
		strings.Replace(sourceReply(sourceBody), "{", `{"Note":"DEFER",`, 1),
	} {
		if err := g.Ledger.DB.Update(func(tx *bolt.Tx) error {
			var op Operation
			if err := get(tx, operations, key(1, "op"), &op); err != nil {
				return err
			}
			op.Answer = corrupt
			return save(tx, operations, key(1, "op"), op)
		}); err != nil {
			t.Fatal(err)
		}
		if r, err := g.Review(t.Context(), 1, 10, "op", sourceInput()); err == nil || r.Note != "" || calls != 1 {
			t.Fatal("corrupt cache returned a program or caused a second call")
		}
	}
}
