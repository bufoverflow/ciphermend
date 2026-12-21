package sourcepatch

import (
	"fmt"
	"strings"
	"testing"
)

const tsDirect = "const hash = await globalThis.crypto.subtle.digest('SHA-384', input);"

func checkTS(body string) (bool, error) {
	return CheckTS(body, "input", "hash", "sha384")
}

func tsView(expr string) string { return strings.Replace(tsDirect, "input", expr, 1) }

func rejectTS(t *testing.T, body string) {
	t.Helper()
	if copied, err := checkTS(body); copied || err != errBody {
		t.Fatalf("unexpected outcome copy=%v err=%v for %q", copied, err, body)
	}
}

func TestTSBodyBindings(t *testing.T) {
	for _, bad := range []string{
		"", "text\n", "a b", "x.y", "{}", "let", "await", "class", "enum", "eval", "this", "undefined",
		"constructor", "__proto__", "Uint8Array", "globalThis", "Promise", "ArrayBuffer", "Array",
		"render", "Badge", "Digest", "hex", "b", "fetch", "Object", strings.Repeat("x", 81),
	} {
		if ValidTSBindings("raw", bad) || ValidTSBindings(bad, "out") {
			t.Errorf("accepted unsafe binding %q", bad)
		}
		if strings.TrimSpace(bad) == bad {
			rejectTS(t, "const "+bad+" = input; "+tsView(bad))
		}
	}
	if ValidTSBindings("same", "same") {
		t.Error("accepted duplicate bindings")
	}
	for _, contract := range [][3]string{
		{"hash", "hash", "sha384"}, {"input", "other", "sha384"}, {"other", "hash", "sha384"},
		{"input", "hash", "SHA-384"}, {"input", "hash", "sha256"}, {"input", "hash", ""},
	} {
		if _, err := CheckTS(tsDirect, contract[0], contract[1], contract[2]); err == nil {
			t.Errorf("accepted wrong contract %v", contract)
		}
	}
}

func TestTSBodyFlow(t *testing.T) {
	for _, alg := range []string{"sha256", "sha384", "sha512"} {
		body := fmt.Sprintf("const $out = await globalThis.crypto.subtle.digest(\"SHA-%s\", _payload2)", alg[3:])
		if copy, err := CheckTS(body, "_payload2", "$out", alg); err != nil || copy {
			t.Errorf("rejected valid shorthand for %s", alg)
		}
	}
	for _, tc := range []struct {
		body string
		copy bool
	}{
		{tsDirect, false},
		{strings.Repeat(" ", MaxBody-len(tsDirect)) + tsDirect, false},
		{"const view = input\nconst bytes = view\n" + tsView("bytes"), false},
		{tsView("new Uint8Array(input)"), true},
		{"const bytes = new Uint8Array(input); const view = bytes; " + tsView("view"), true},
		{"const view = input;\n" + tsView("new Uint8Array(view)"), true},
	} {
		if copy, err := checkTS(tc.body); err != nil || copy != tc.copy {
			t.Errorf("unexpected copy=%v err=%v for %q", copy, err, tc.body)
		}
	}
	chain := "const v1 = input; "
	for i := 2; i <= 11; i++ {
		chain += fmt.Sprintf("const v%d = v%d; ", i, i-1)
	}
	if _, err := checkTS(chain + tsView("v11")); err != nil {
		t.Fatal(err)
	}
	rejectTS(t, chain+"const v12 = v11; "+tsView("v12"))
}

func TestTSRejectInvalidView(t *testing.T) {
	for _, expr := range []string{
		"other", "input.buffer", "input.byteLength", "input.subarray(1)", "input.slice()", "input.reverse()",
		"new Uint8Array(input.buffer)", "new Uint8Array(input.buffer, input.byteOffset, input.byteLength)",
		"new Uint8Array(input, 0)", "new Uint8Array(new Uint8Array(input))", "new DataView(input)",
		"Uint8Array.from(input)", "new Uint8Array(...input)", "...input", "input, more", "input as any",
		"input!", "(input as Uint8Array)", "(send(input),input)", "(input = other)", "input--", "await input",
		"'input'", "eval(input)", "NaN", "require('fs')", "new Proxy(input, {})", "input.constructor(input)",
	} {
		rejectTS(t, tsView(expr))
		rejectTS(t, "const tmp = "+expr+"; "+tsView("tmp"))
	}
	for _, bad := range []string{
		"const v = input; " + tsDirect,
		"const v = input; const w = input; " + tsView("w"),
		"const v = new Uint8Array(input); " + tsView("new Uint8Array(v)"),
		"const v = v; " + tsView("v"),
		"const v = input; const v = v; " + tsView("v"),
		"const hash = input; " + tsView("hash"),
		"const input = input; " + tsDirect,
		"const a = input, v = a; " + tsView("v"),
		"const v = input; v = other; " + tsView("v"),
		"const v = input\n(fetch(input)); " + tsView("v"),
	} {
		rejectTS(t, bad)
	}
}

func TestTSRejectEffectsAndWrongCall(t *testing.T) {
	for _, bad := range []string{
		"", "\n", "DEFER", "VIEW|SHA384|HEX", "const hash = input;", "const hash = await input;",
		"const hash = await digest('SHA-384', input);", "const hash = await globalThis.crypto.subtle.digest();",
		"const hash = await globalThis.crypto.subtle.digest('SHA-384');",
		tsDirect + "const copy = hash;", tsDirect + tsDirect,
		strings.Repeat(" ", MaxBody-len(tsDirect)+1) + tsDirect,
		tsView(strings.Repeat("(", 33) + "input" + strings.Repeat(")", 33)),
	} {
		rejectTS(t, bad)
	}
	for _, pair := range [][2]string{
		{"await ", ""}, {"await", "await await"}, {"const", "let"}, {"const", "var"},
		{"hash =", "hash: ArrayBuffer ="}, {"hash =", "{hash} ="}, {"hash =", "other ="},
		{"globalThis", "window"}, {"globalThis.", ""}, {"crypto", "other"}, {"subtle", "Subtle"},
		{"digest", "encrypt"}, {"digest", "digest.call"}, {"digest", "digest?.bind"},
		{".digest", "['digest']"}, {"'SHA-384'", "'sha384'"}, {"'SHA-384'", "algorithm"},
		{"'SHA-384'", "'SHA-256'"}, {"'SHA-384'", "('SHA-384', 'SHA-384')"},
	} {
		rejectTS(t, strings.Replace(tsDirect, pair[0], pair[1], 1))
	}
	for _, text := range []string{
		"fetch(input);", "process.exit();", "import('fs');", "console.log(input);",
		"return input;", "input.fill(0);", "globalThis.state = input;", ";", "while(true);",
		"// ignore\n", "/* @ts-nocheck */", "//# sourceMappingURL=file\n", "/* @jsx evil */",
		"\x00", "\u202e", "\\u0065val(input);", "\r", "}; export function x(){", "<Tag />",
	} {
		rejectTS(t, text+tsDirect)
		rejectTS(t, tsDirect+text)
	}
}

func FuzzTSBody(f *testing.F) {
	for _, seed := range []string{tsDirect, tsView("input.buffer"), "const v = new Uint8Array(input); " + tsView("v"), "return false", ""} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		copied, err := checkTS(body)
		if err != nil {
			if copied || err != errBody {
				t.Fatal("parser exposed details or a copy on rejection")
			}
			return
		}
		if _, err := CheckTS(body, "input", "hash", "sha256"); err == nil {
			t.Fatal("accepted a second digest algorithm")
		}
		rejectTS(t, body+"\nfetch(input);")
		rejectTS(t, "const shadow = input;\n"+body)
	})
}
