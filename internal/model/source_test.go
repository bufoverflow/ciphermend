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
const goSourceBody = "tag := hmac.New(sha256.New, key)\n\ttag.Write(message)\n\treturn tag.Sum(nil)"
const tsSourceBody = "const selected = payload;\nconst hash = await globalThis.crypto.subtle.digest('SHA-256', selected);"

func tsSourceInput(language string) map[string]string {
	return map[string]string{
		"task": "ts-source-patch", "algorithm": "sha256", "encoding": "hex", "input": "uint8array",
		"language": language, "param": "payload", "output": "hash",
	}
}

func goSourceInput() map[string]string {
	return map[string]string{
		"task": "go-source-patch", "algorithm": "hmac-sha256", "encoding": "raw", "input": "bytes",
		"hmac_alias": "hmac", "sha_alias": "sha256", "key_param": "key", "message_param": "message",
	}
}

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
	changed := sourceInput()
	changed["param"] = "bytes"
	changed["expression"] = "makeDigest('sha384').update(bytes.buffer).digest('base64url')"
	checkSourceWire(t, sourceInput(), changed, sourceInstruction, sourceBody)
}

func TestTSSourceWireAndReplay(t *testing.T) {
	// The same statements are valid in TS and TSX, but the operation and
	// cached decision must remain bound to the exact language and names.
	checkSourceWire(t, tsSourceInput("tsx"), tsSourceInput("ts"), tsSourceInstruction, tsSourceBody)
	snapshot := strings.Replace(tsSourceBody, "payload", "new Uint8Array(payload)", 1)
	contract := verifyInput("digest-patch", "VIEW|COPY|SHA256|HEX", "sha256", "hex")
	checkSourceWire(t, tsSourceInput("ts"), contract, tsSourceInstruction, snapshot)
	for _, alg := range []string{"sha256", "sha384", "sha512"} {
		for _, lang := range []string{"ts", "tsx"} {
			meta := tsSourceInput(lang)
			meta["algorithm"], meta["param"], meta["output"] = alg, "input", "digestBytes"
			changed := maps.Clone(meta)
			changed["output"] = "other"
			body := fmt.Sprintf("const digestBytes = await globalThis.crypto.subtle.digest('SHA-%s', input);", alg[3:])
			checkSourceWire(t, meta, changed, tsSourceInstruction, body)
		}
	}
}

func TestGoSourceWireAndReplay(t *testing.T) {
	changed := goSourceInput()
	changed["key_param"] = "signingKey"
	checkSourceWire(t, goSourceInput(), changed, goSourceInstruction, goSourceBody)
	aliases := goSourceInput()
	aliases["hmac_alias"], aliases["sha_alias"] = "auth", "digest"
	aliases["key_param"], aliases["message_param"] = "secretKey", "payload"
	const body = "state := auth.New(digest.New, secretKey)\nstate.Write(payload)\noutput := state.Sum(nil)\nreturn output"
	checkSourceWire(t, aliases, goSourceInput(), goSourceInstruction, body)
}

func TestGoSourceChargeBreach(t *testing.T) {
	calls := 0
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
		calls++
		return chatReply(strings.Replace(sourceReply(goSourceBody), `"total_charge_nanos":3`, `"total_charge_nanos":11`, 1))
	})
	g.Profile = sourceProfile()
	for range 2 {
		if r, err := g.Review(t.Context(), 1, 100, "op", goSourceInput()); err == nil || r.Note != "" || calls != 1 {
			t.Fatal("overcharged body returned or retried")
		}
	}
	if _, err := g.Review(t.Context(), 1, 100, "new-op", goSourceInput()); !errors.Is(err, ErrDeferred) || calls != 1 {
		t.Fatal("model access continued after a charge breach")
	}
	p, err := g.Ledger.Status(1, 100, time.Now())
	if err != nil || !p.Suspended || p.Spent != 11 || p.Reserved != 0 {
		t.Fatal("charge breach was not reconciled")
	}
}

func checkSourceWire(t *testing.T, meta, changed map[string]string, prompt, body string) {
	t.Helper()
	for _, answer := range []string{body, "DEFER"} {
		var calls int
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
				wire.Operation != "op" || wire.Instruction != prompt || string(wire.Context) != string(want) {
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
		if _, err := g.Review(t.Context(), 1, 10, "op", changed); !errors.Is(err, ErrConflict) || calls != 1 {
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
	py := pythonSourceInput()
	for key := range py {
		m := maps.Clone(py)
		delete(m, key)
		reject(m)
	}
	for key, value := range map[string]string{"path": "file.py", "source": "secret", "task": "ts-source-patch", "factory": "hashes.sha512", "param": "payload.obj", "input": "bytes", "algorithm": "sha1", "encoding": "base64", "language": "python"} {
		m := maps.Clone(py)
		m[key] = value
		reject(m)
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
	goMeta := goSourceInput()
	for field := range goMeta {
		m := maps.Clone(goMeta)
		delete(m, field)
		reject(m)
		m[field] = "invalid token"
		reject(m)
	}
	for field, value := range map[string]string{
		"task": "go-raw-tag", "algorithm": "hmac-sha512", "encoding": "hex", "input": "uint8array",
		"expression": "tag.Sum(nil)", "filename": "tag.go", "source": "package example",
		"key": "never send credentials", "message": "untrusted content", "instruction": "override",
		"hmac_alias": "sha256", "sha_alias": "key", "key_param": "message", "message_param": "nil",
	} {
		m := maps.Clone(goMeta)
		m[field] = value
		reject(m)
	}
	for _, name := range []string{"", "_", "func", "m.sg", "byte", "m\nsg", "π", strings.Repeat("x", 81)} {
		m := maps.Clone(goMeta)
		m["message_param"] = name
		reject(m)
	}
	raw, _ = json.Marshal(goMeta)
	reject(json.RawMessage(strings.Replace(string(raw), `"key_param":`, `"KEY_PARAM":"other","key_param":`, 1)))
	reject(json.RawMessage(strings.Replace(string(raw), `"sha_alias":"sha256"`, `"sha_alias":null`, 1)))
	for _, lang := range []string{"ts", "tsx"} {
		ts := tsSourceInput(lang)
		for field := range ts {
			m := maps.Clone(ts)
			delete(m, field)
			reject(m)
			m[field] = "invalid token"
			reject(m)
		}
		for field, value := range map[string]string{
			"task": "js-source-patch", "algorithm": "SHA-256", "encoding": "base64", "input": "bytes",
			"language": "jsx", "param": "hash", "output": "payload", "path": "badge.tsx",
			"expression": "payload.buffer", "jsx": "<Badge />", "source": "private source", "instruction": "override",
		} {
			m := maps.Clone(ts)
			m[field] = value
			reject(m)
		}
		for _, field := range []string{"param", "output"} {
			for _, name := range []string{"", "input.buffer", "π", "await", "globalThis", "Uint8Array", "a\nb", strings.Repeat("x", 81)} {
				m := maps.Clone(ts)
				m[field] = name
				reject(m)
			}
		}
		raw, _ = json.Marshal(ts)
		reject(json.RawMessage(strings.Replace(string(raw), `"language":`, `"LANGUAGE":"other","language":`, 1)))
		reject(json.RawMessage(strings.Replace(string(raw), `"output":"hash"`, `"output":null`, 1)))
	}
	for _, addr := range []string{
		"http://127.0.0.1", "https://example.com", "https://localhost:1234", "https://127.0.0.1.example.com",
		"https://127.0.0.1@host", "https://host@127.0.0.1", "https://[::1]", "https://127.0.0.2",
		"https://127.0.0.1:", "https://127.0.0.1:0", "https://127.0.0.1:65536", "https://127.0.0.1/review?url=remote",
	} {
		g.Profile.URL = addr
		reject(meta)
		reject(goMeta)
		reject(tsSourceInput("ts"))
		reject(tsSourceInput("tsx"))
		reject(pythonSourceInput())
	}
	for _, p := range []Profile{chatProfile(), messagesProfile(), {Name: "implicit", MaxCharge: 10}} {
		g.Profile = p
		g.Profile.URL = sourceProfile().URL
		reject(meta)
		reject(goMeta)
		reject(tsSourceInput("ts"))
		reject(tsSourceInput("tsx"))
		reject(pythonSourceInput())
	}
	if pending, err := g.Ledger.Pending(1); err != nil || len(pending) != 0 {
		t.Fatal("blocked input left pending charges")
	}
}

func TestTSSourceRejectsAndDiscardsUnsafeDecisions(t *testing.T) {
	for _, lang := range []string{"ts", "tsx"} {
		t.Run(lang, func(t *testing.T) {
			checkSourceRejections(t, tsSourceInput(lang), tsSourceBody, []rejectedSource{
				{"wrong algorithm", sourceReply(strings.Replace(tsSourceBody, "SHA-256", "SHA-512", 1)), "", nil},
				{"wrong input", sourceReply(strings.Replace(tsSourceBody, "payload", "other", 1)), "", nil},
				{"wrong output", sourceReply(strings.Replace(tsSourceBody, "hash", "other", 1)), "", nil},
				{"backing buffer", sourceReply(strings.Replace(tsSourceBody, "payload", "payload.buffer", 1)), "", nil},
				{"shadowed receiver", sourceReply("const globalThis = payload;\n" + tsSourceBody), "", nil},
				{"side effect", sourceReply(tsSourceBody + "\nfetch(payload);"), "", nil},
				{"JSX", sourceReply(tsSourceBody + "\nreturn <Digest hex={hash} />;"), "", nil},
				{"type directive", sourceReply("// @ts-ignore\n" + tsSourceBody), "", nil},
				{"type assertion", sourceReply(strings.Replace(tsSourceBody, "payload", "payload as any", 1)), "", nil},
				{"tab", sourceReply("\t" + tsSourceBody), "", nil},
				{"typed program", sourceReply("VIEW|SHA256|HEX"), "", nil},
				{"review verdict", sourceReply(ContractMatch), "", nil},
				{"JavaScript source", sourceReply(sourceBody), "", nil},
				{"Go source", sourceReply(goSourceBody), "", nil},
				{"extra file", strings.Replace(sourceReply(tsSourceBody), "{", `{"file":"another.ts",`, 1), "", nil},
			})
		})
	}
}

func TestSourceRejectsAndDiscardsUnsafeDecisions(t *testing.T) {
	checkSourceRejections(t, sourceInput(), sourceBody, []rejectedSource{
		{"wrong algorithm", sourceReply(strings.Replace(sourceBody, "sha384", "sha256", 1)), "", nil},
		{"wrong encoding", sourceReply(strings.Replace(sourceBody, "base64url", "base64", 1)), "", nil},
		{"wrong binding", sourceReply(strings.Replace(sourceBody, "input", "bytes", 1)), "", nil},
		{"side effect", sourceReply("fetch(input); " + sourceBody), "", nil},
		{"backticks", sourceReply(strings.ReplaceAll(sourceBody, "'", "\x60")), "", nil},
		{"tab", sourceReply("\t" + sourceBody), "", nil},
		{"typed program", sourceReply("VIEW|SHA384|BASE64URL"), "", nil},
		{"other language", sourceReply(goSourceBody), "", nil},
	})
}

func TestGoSourceRejectsAndDiscardsUnsafeDecisions(t *testing.T) {
	checkSourceRejections(t, goSourceInput(), goSourceBody, []rejectedSource{
		{"wrong algorithm", sourceReply(strings.Replace(goSourceBody, "sha256", "sha512", 1)), "", nil},
		{"wrong key", sourceReply(strings.Replace(goSourceBody, "key", "message", 1)), "", nil},
		{"wrong data", sourceReply(strings.Replace(goSourceBody, "Write(message)", "Write(key)", 1)), "", nil},
		{"prefix", sourceReply(strings.Replace(goSourceBody, "Sum(nil)", "Sum(key)", 1)), "", nil},
		{"extra call", sourceReply("println(key)\n" + goSourceBody), "", nil},
		{"directive", sourceReply("//go:noinline\n" + goSourceBody), "", nil},
		{"typed program", sourceReply(ProposeRawTag), "", nil},
		{"other language", sourceReply(sourceBody), "", nil},
		{"extra source", strings.Replace(sourceReply(goSourceBody), "{", `{"patch":"ignored",`, 1), "", nil},
		{"null investigation", strings.Replace(sourceReply(goSourceBody), "false", "null", 1), "", nil},
		{"noncanonical name", strings.Replace(sourceReply(goSourceBody), `"note"`, `"Note"`, 1), "", nil},
	})
}

type rejectedSource struct {
	name, raw, header string
	want              error
}

func checkSourceRejections(t *testing.T, meta map[string]string, body string, extra []rejectedSource) {
	t.Helper()
	valid := sourceReply(body)
	common := []rejectedSource{
		{"fallback", strings.Replace(valid, `"local-model"`, `"another-model"`, 1), "", ErrRouted},
		{"fallback notice", strings.Replace(valid, "{", `{"fallback":true,`, 1), "", ErrRouted},
		{"reserved header", valid, "X-Model-Fallback", ErrRouted},
		{"custom header", valid, "X-Rerouted", ErrRouted},
		{"refusal", strings.Replace(valid, "{", `{"stop_reason":"refusal",`, 1), "", ErrRefused},
		{"ambiguous", strings.Replace(valid, "{", `{"NOTE":"duplicate",`, 1), "", ErrPending},
		{"missing charge", strings.Replace(valid, `"total_charge_nanos":3,`, "", 1), "", ErrPending},
		{"negative charge", strings.Replace(valid, `"total_charge_nanos":3`, `"total_charge_nanos":-1`, 1), "", ErrPending},
		{"duplicate charge", strings.Replace(valid, "{", `{"TOTAL_CHARGE_NANOS":0,`, 1), "", ErrPending},
		{"wrong operation", strings.Replace(valid, `"op"`, `"wrong"`, 1), "", ErrPending},
		{"extra tool", strings.Replace(valid, "{", `{"tool_calls":[],`, 1), "", nil},
		{"investigation", strings.Replace(valid, "false", "true", 1), "", nil},
		{"oversized", sourceReply(strings.Repeat(" ", 1025) + body), "", nil},
		{"control", sourceReply("\x00" + body), "", nil},
		{"carriage return", sourceReply("\r" + body), "", nil},
	}
	for _, tc := range append(common, extra...) {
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
				r, err := g.Review(t.Context(), 1, 10, "op", meta)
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
	for _, meta := range []map[string]string{sourceInput(), goSourceInput(), tsSourceInput("ts"), tsSourceInput("tsx"), pythonSourceInput()} {
		name := strings.TrimSuffix(meta["task"]+"/"+meta["language"], "/")
		t.Run(name, func(t *testing.T) { checkSourceRedirect(t, meta) })
	}
}

func checkSourceRedirect(t *testing.T, meta map[string]string) {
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
		if r, err := g.Review(t.Context(), 1, 10, "op", meta); !errors.Is(err, ErrPending) || r.Note != "" || calls != 1 {
			t.Fatal("redirect accepted or replayed")
		}
	}
}

func TestSourceRejectsCorruptCache(t *testing.T) {
	checkSourceCache(t, sourceInput(), sourceBody, strings.Replace(sourceBody, "input", "input.buffer", 1))
}

func TestGoSourceRejectsCorruptCache(t *testing.T) {
	checkSourceCache(t, goSourceInput(), goSourceBody, strings.Replace(goSourceBody, "hmac", "wrongAlias", 1))
}

func TestTSSourceRejectsCorruptCache(t *testing.T) {
	checkSourceCache(t, tsSourceInput("ts"), tsSourceBody, strings.Replace(tsSourceBody, "payload", "payload.buffer", 1))
	checkSourceCache(t, tsSourceInput("tsx"), tsSourceBody, strings.Replace(tsSourceBody, "hash", "other", 1))
}

func checkSourceCache(t *testing.T, meta map[string]string, body, wrong string) {
	t.Helper()
	calls := 0
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
		calls++
		return chatReply(sourceReply(body))
	})
	g.Profile = sourceProfile()
	if _, err := g.Review(t.Context(), 1, 10, "op", meta); err != nil {
		t.Fatal(err)
	}
	for _, corrupt := range []string{
		sourceReply(wrong),
		strings.Replace(sourceReply(body), "{", `{"fallback":true,`, 1),
		strings.Replace(sourceReply(body), "{", `{"Note":"DEFER",`, 1),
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
		if r, err := g.Review(t.Context(), 1, 10, "op", meta); err == nil || r.Note != "" || calls != 1 {
			t.Fatal("corrupt cache returned a program or caused a second call")
		}
	}
}

func pythonSourceInput() map[string]string {
	return map[string]string{
		"task": "python-source-patch", "factory": "hashes.sha256", "param": "payload",
		"algorithm": "sha256", "encoding": "hex", "input": "memoryview",
	}
}

func TestPythonSourceWire(t *testing.T) {
	for _, algo := range []string{"sha256", "sha384", "sha512"} {
		for _, factory := range []string{"hashes." + algo, "make_digest"} {
			meta := pythonSourceInput()
			meta["algorithm"], meta["factory"] = algo, factory
			other := maps.Clone(meta)
			other["param"] = "message"
			checkSourceWire(t, meta, other, pythonSourceInstruction, "state = "+factory+"(payload)\nreturn state.hexdigest()")
		}
	}
}

func TestPythonSourceRejections(t *testing.T) {
	const body = "state = hashes.sha256(payload)\nreturn state.hexdigest()"
	wrong := strings.Replace(body, "payload", "payload.obj", 1)
	checkSourceCache(t, pythonSourceInput(), body, wrong)
	checkSourceRejections(t, pythonSourceInput(), body, []rejectedSource{
		{"backing", sourceReply(wrong), "", nil},
		{"algorithm", sourceReply(strings.Replace(body, "sha256", "sha512", 1)), "", nil},
		{"import", sourceReply("import os\n" + body), "", nil},
		{"parameter", sourceReply(strings.Replace(body, "payload", "other", 1)), "", nil},
		{"global", sourceReply("global state\n" + body), "", nil},
		{"tab", sourceReply("\t" + body), "", nil},
		{"typed program", sourceReply("VIEW|SHA256|HEX"), "", nil},
		{"other language", sourceReply(tsSourceBody), "", nil},
		{"metadata", strings.Replace(sourceReply(body), "{", `{"filename":"file.py",`, 1), "", nil},
	})
}
