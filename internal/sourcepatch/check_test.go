package sourcepatch

import (
	"strings"
	"testing"
)

const direct = `return makeDigest('sha384').update(input).digest('base64url');`
const split = `const hash = makeDigest('sha384');
hash.update(input);
return hash.digest('base64url');`
const selected = `new Uint8Array(input.buffer, input.byteOffset, input.byteLength)`

func check(body string) (bool, error) {
	return Check(body, "makeDigest", "input", "sha384", "base64url")
}

func TestSourceBodies(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		copy       bool
	}{
		{"chained", direct, false},
		{"statements", split, false},
		{"view", "const bytes = " + selected + ";\n" + strings.Replace(split, "input", "bytes", 1), false},
		{"copy", strings.Replace(split, "input", "new Uint8Array(input)", 1), true},
		{"aliases", `const $source = input;
const snapshot = new Uint8Array($source);
const h = makeDigest("sha384");
const writer = h;
const updated = writer.update(snapshot);
const encoded = updated.digest("base64url");
return encoded;`, true},
		{"view of selected copy", `const v = new Uint8Array(input)
const bytes = new Uint8Array(v.buffer, v.byteOffset, v.byteLength)
return makeDigest("sha384").update(bytes).digest("base64url")`, true},
		{"line breaks", "\r\n\t" + strings.ReplaceAll(split, ";\n", "\r\n\t"), false},
		{"max bytes", strings.Repeat(" ", MaxBody-len(direct)) + direct, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if copy, err := check(tc.body); err != nil || copy != tc.copy {
				t.Fatalf("copy %t, err %v", copy, err)
			}
		})
	}
	for _, alg := range []string{"sha256", "sha384", "sha512"} {
		for _, enc := range []string{"hex", "base64", "base64url"} {
			body := strings.NewReplacer("makeDigest", "_fromRepo", "input", "chunk2", "sha384", alg, "base64url", enc).Replace(split)
			if _, err := Check(body, "_fromRepo", "chunk2", alg, enc); err != nil {
				t.Errorf("rejected %s %s with custom bindings", alg, enc)
			}
		}
	}
}

func TestBoundContract(t *testing.T) {
	for _, bad := range []string{
		"", "a.b", "$b()", "two words", "missing\n", "return", "new", "let", "const", "this",
		"true", "null", "eval", "arguments", "await", "yield", "Uint8Array", "globalThis", "process",
		"__proto__", "constructor", "Function", "require", "Buffer", "exports", strings.Repeat("a", 81),
	} {
		if ValidIdentifier(bad) {
			t.Errorf("accepted identifier %q", bad)
		}
	}
	for _, fields := range [][4]string{
		{"input", "input", "sha384", "base64url"},
		{"other", "input", "sha384", "base64url"},
		{"makeDigest", "payload", "sha384", "base64url"},
		{"makeDigest", "input", "sha512", "base64url"},
		{"makeDigest", "input", "sha384", "base64"},
	} {
		if _, err := Check(direct, fields[0], fields[1], fields[2], fields[3]); err == nil {
			t.Errorf("accepted mismatched contract %v", fields)
		}
	}
	for _, bad := range [][2]string{{"md5", "hex"}, {"sha384", "utf8"}, {"SHA384", "base64url"}} {
		body := strings.NewReplacer("sha384", bad[0], "base64url", bad[1]).Replace(direct)
		if _, err := Check(body, "makeDigest", "input", bad[0], bad[1]); err == nil {
			t.Errorf("accepted unsupported contract %v", bad)
		}
	}
}

func TestStatementLimit(t *testing.T) {
	body := "const a = input; const b = a; const c = b; const d = c; const e = d; " +
		"const f = e; const g = f; const h = g; const i = h; const j = i; const k = j; "
	if _, err := check(body + strings.Replace(direct, "input", "k", 1)); err != nil {
		t.Fatal(err)
	}
	reject(t, body+"const l = k; "+strings.Replace(direct, "input", "l", 1))
}

func reject(t *testing.T, body string) {
	t.Helper()
	if copied, err := check(body); copied || err != errBody {
		t.Errorf("expected generic rejection, got copied=%v err=%v for %q", copied, err, body)
	}
}

func TestRejectUnsafeBodies(t *testing.T) {
	for name, prefix := range map[string]string{
		"process":          "process.exit();",
		"network":          "fetch(input);",
		"global":           "globalThis.secrets(input);",
		"reflection":       "input.constructor.constructor('return process')();",
		"console":          "console.log(input);",
		"dynamic import":   "import('fs');",
		"module":           "require('fs');",
		"write":            "input.fill(0);",
		"reassignment":     "input = data;",
		"prototype":        "input.__proto__.report = input;",
		"debugger":         "debugger;",
		"exception":        "throw input;",
		"loop":             "while(true);",
		"condition":        "if(input) return input;",
		"empty statement":  ";",
		"directives":       "'use strict';",
		"line comment":     "// call something\n",
		"block comment":    "/* test */",
		"source map":       "//# sourceMappingURL=file\n",
		"wrapper":          "}; function forged(input){",
		"shadow param":     "const input = data;",
		"shadow factory":   "const makeDigest = input;",
		"shadow intrinsic": "const Uint8Array = input;",
		"unused":           "const dead = new Uint8Array(input);",
		"multiple hash":    "const hash = makeDigest('sha384');",
		"escaped token":    `\u0065val(input);`,
		"unicode":          "\u202e",
		"NUL":              "\x00",
		"overflow":         strings.Repeat(" ", MaxBody-len(direct)+1),
	} {
		t.Run(name, func(t *testing.T) {
			reject(t, prefix+direct)
			reject(t, direct+prefix)
		})
	}
}

func TestRejectInvalidByteFlow(t *testing.T) {
	for _, expr := range []string{
		"input.buffer", "input.byteLength", "new Uint8Array(input.buffer)",
		"new Uint8Array(input.buffer, input.byteOffset)", "new Uint8Array(input.buffer, 0, input.byteLength)",
		"new Uint8Array(input.buffer, input.byteOffset, other.byteLength)",
		"new Uint8Array(other.buffer, other.byteOffset, other.byteLength)",
		"new Uint8Array(input.buffer, input.byteLength, input.byteOffset)",
		"new Uint8Array(input.buffer, input.byteOffset, input.byteLength, input)",
		"new Uint8Array(input, 0, input.byteLength)", "new Uint8Array(new Uint8Array(input))",
		"new Uint16Array(input)", "Buffer.from(input)", "input.slice(1)", "input.reverse()",
		"Array.from(input)", "'abc'", "0", "null", "...input", "input, 'utf8'",
		"(fetch(input), input)", "input.constructor(input)", "eval(input)", "require('fs')",
		"makeDigest('sha384')", "input = input", "(x => x)(input)", "input['buffer']",
	} {
		reject(t, strings.Replace(direct, "input", expr, 1))
	}
}

func TestRejectInvalidControlAndHashFlow(t *testing.T) {
	for _, body := range []string{
		"", " ", "DEFER", "return", "return input;", "return 'constant';", "return (",
		"return makeDigest('sha384');", "return makeDigest('sha384').digest('base64url');",
		"return makeDigest('sha384').update(input);",
		"return makeDigest('sha384').update(input).update(input).digest('base64url');",
		"const h = makeDigest('sha384'); const other = h; other.update(input); h.update(input); return h.digest('base64url');",
		"const h = makeDigest('sha384'); h.update(input); const d = h.digest('base64url'); return h.digest('base64url');",
		"const h = makeDigest('sha384'); const x = h.update(input); return h.digest('base64url');",
		"const a = input, b = a; " + strings.Replace(direct, "input", "b", 1),
		"const a = input; const a = input; " + strings.Replace(direct, "input", "a", 1),
		"const a = b; const b = input; " + strings.Replace(direct, "input", "a", 1),
		"const a = a; " + strings.Replace(direct, "input", "a", 1),
		"const a = input; " + strings.Replace(direct, "input", "new Uint8Array(a.buffer, input.byteOffset, a.byteLength)", 1),
		"const h = makeDigest('sha384'); h; h.update(input); return h.digest('base64url');",
		"const h = makeDigest('sha384'); return (h.update(input), h.digest('base64url'));",
		"const makeDigest = makeDigest('sha384'); return makeDigest.update(input).digest('base64url');",
		"const Uint8Array = input; " + strings.Replace(direct, "input", "Uint8Array", 1),
		strings.Replace(split, "const", "var", 1), strings.Replace(split, "const", "let", 1),
		strings.Replace(split, "return ", "return\n", 1), strings.Replace(split, "return ", "", 1),
		strings.Replace(split, "hash.update", "hash['update']", 1),
		strings.Replace(split, "hash.digest", "hash?.digest", 1),
		strings.Replace(split, "makeDigest", "makeDigest.call", 1),
		strings.Replace(split, "hash.update(input)", "hash.update.call(hash, input)", 1),
		strings.Replace(split, "hash.update(input)", "input.update(hash)", 1),
		strings.Replace(split, "'sha384'", "algorithm", 1),
		strings.Replace(split, "'base64url'", "encoding", 1),
		strings.Replace(split, "'sha384'", "'sha384', input", 1),
		strings.Replace(split, "input", strings.Repeat("(", 33)+"input"+strings.Repeat(")", 33), 1),
	} {
		reject(t, body)
	}
}

func FuzzCheck(f *testing.F) {
	for _, body := range []string{direct, split, "", "new ", strings.Repeat("(", MaxBody), "return;\x00"} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		copied, err := check(body)
		if err != nil {
			if err != errBody || copied {
				t.Fatal("rejection disclosed information")
			}
			return
		}
		if repeat, e := check(body); repeat != copied || e != nil {
			t.Fatal("unstable decision")
		}
		reject(t, body+"\nprocess.exit();")
		reject(t, "input.fill(0);\n"+body)
	})
}
