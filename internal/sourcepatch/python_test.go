package sourcepatch

import (
	"fmt"
	"strings"
	"testing"
)

const pyDirect = "return hashes.sha256(payload).hexdigest()"

func checkPython(body string) (bool, error) {
	return CheckPython(body, "hashes.sha256", "payload", "sha256")
}

func rejectPython(t *testing.T, body string) {
	t.Helper()
	if copied, err := checkPython(body); copied || err != errBody {
		t.Errorf("invalid Python body %q produced copy=%t, err=%v", body, copied, err)
	}
}

func TestPythonBindings(t *testing.T) {
	for _, name := range []string{
		"", " ", "_", "x ", "0x", "_α", "K", "\x00", "x\n", "$fn", "x.a", "a()", "x[y]", "__import__",
		"__builtins__", "__class__", "__debug__", "__x", "bytes", "bytearray", "str", "memoryview",
		"match", "type", "except", "global", "nonlocal", "async", "await", "yield", "True", "None", "eval",
		"globals", "exec", "compile", "breakpoint", "import", strings.Repeat("a", 81),
	} {
		if ValidPythonIdentifier(name) || ValidPythonBindings(name, "v", "sha256") ||
			ValidPythonBindings("sha256", name, "sha256") || ValidPythonBindings(name+".sha256", "v", "sha256") {
			t.Errorf("unsafe identifier %q", name)
		}
		if name == strings.TrimSpace(name) {
			rejectPython(t, name+" = payload\nreturn hashes.sha256("+name+").hexdigest()")
		}
	}
	for _, f := range []string{
		"payload", "payload.sha256", "hashes.", ".sha256", "hashes.load.sha256", "hashes.SHA256",
		"hashes.sha384", "hashes.md5", "hashes.new", "hashes .sha256", strings.Repeat("a", 81) + ".sha256",
	} {
		if ValidPythonBindings(f, "payload", "sha256") {
			t.Errorf("unsafe constructor %q", f)
		}
	}
	for _, alg := range []string{"", "SHA-256", "SHA256", "sha224", "md5", "sha256\x00"} {
		if _, err := CheckPython("return digest(v).hexdigest()", "digest", "v", alg); err != errBody {
			t.Errorf("accepted unsupported algorithm %q", alg)
		}
	}
}

func TestPythonBodyDataFlow(t *testing.T) {
	for _, alg := range []string{"sha256", "sha384", "sha512"} {
		for _, f := range []string{"hashlib." + alg, alg, "_build2", strings.Repeat("a", 80) + "." + alg} {
			body := "state = " + f + "(_input2)\nreturn state.hexdigest()"
			if copied, err := CheckPython(body, f, "_input2", alg); err != nil || copied {
				t.Errorf("invalid result for factory %q", f)
			}
		}
	}
	for body, want := range map[string]bool{
		pyDirect:        false,
		pyDirect + "\n": false,
		"h = hashes.sha256(payload)\nreturn h.hexdigest()":                                              false,
		"h=hashes.sha256()\nh.update(payload)\nreturn h.hexdigest()":                                    false,
		"h=hashes.sha256()\nchunk=payload\nstate=h\nstate.update(chunk)\nr=state.hexdigest()\nreturn r": false,
		"v = payload\ns = hashes.sha256(v)\na = s.hexdigest()\nb = a\nreturn  b":                        false,
		"return hashes.sha256(bytes(payload)).hexdigest()":                                              true,
		"return hashes.sha256(payload.tobytes()).hexdigest()":                                           true,
		"raw = payload.tobytes()\nh = hashes.sha256()\nh.update(raw)\nreturn h.hexdigest()":             true,
		"v = payload\nh = hashes.sha256()\nh.update(bytes(v))\nreturn h.hexdigest()":                    true,
		"raw = bytes(payload)\ncopy = raw\nreturn hashes.sha256(copy).hexdigest()":                      true,
		strings.Replace(pyDirect, " ", " "+strings.Repeat(" ", MaxBody-len(pyDirect)), 1):               false,
	} {
		if copied, err := checkPython(body); err != nil || copied != want {
			t.Errorf("%q: copied=%v err=%v", body, copied, err)
		}
	}
	aliases := "v1=payload\n"
	for i := 2; i <= 11; i++ {
		aliases += fmt.Sprintf("v%d=v%d\n", i, i-1)
	}
	if _, err := checkPython(aliases + "return hashes.sha256(v11).hexdigest()"); err != nil {
		t.Fatal(err)
	}
	rejectPython(t, aliases+"v12=v11\nreturn hashes.sha256(v12).hexdigest()")
	rejectPython(t, strings.Replace(pyDirect, " ", " "+strings.Repeat(" ", MaxBody-len(pyDirect)+1), 1))
}

func TestPythonRejectWrongDigestOrView(t *testing.T) {
	for _, arg := range []string{
		"", "payload.obj", "payload.nbytes", "payload.obj[:]", "payload[1:]", "payload[::-1]", "payload.toreadonly()",
		"other", "None", "0", "'payload'", "bytes(payload.obj)", "bytearray(payload)", "bytes(bytes(payload))",
		"bytes(payload.tobytes())", "payload.tobytes('F')", "payload.tobytes().tobytes()", "bytes(10**10)",
		"payload,usedforsecurity=False", "*payload", "data=payload", "payload, x", "payload or other",
		"(tmp:=payload)", "f'{payload}'", "payload if False else other", "getattr(payload, 'obj')",
		"eval(payload)", "__import__('sys')", "payload)\nprint(payload", "payload);raise SystemExit(",
	} {
		rejectPython(t, "return hashes.sha256("+arg+").hexdigest()")
		rejectPython(t, "h=hashes.sha256()\nh.update("+arg+")\nreturn h.hexdigest()")
		rejectPython(t, "raw="+arg+"\nreturn hashes.sha256(raw).hexdigest()")
	}
	for _, body := range []string{
		"return hashes.sha384(payload).hexdigest()", "return sha256(payload).hexdigest()",
		"return hashlib.sha256(payload).hexdigest()", "return hashes.sha256(payload).digest()",
		"return hashes.sha256(payload).hexdigest().upper()", "return hashes.sha256().hexdigest()",
		"return hashes.sha256().update(payload).hexdigest()", "return hashes.sha256(payload)",
		"h=hashes.sha256()\nreturn h.hexdigest()", "h=hashes.sha256(payload)\nh.update(payload)\nreturn h.hexdigest()",
		"h=hashes.sha256()\nh.update(payload)\nh.update(payload)\nreturn h.hexdigest()",
		"h=hashes.sha256()\nu=h.update(payload)\nreturn h.hexdigest()",
		"h=hashes.sha256()\nh.update(payload)\na=h.hexdigest()\nreturn h.hexdigest()",
		"h=hashes.sha256()\na=h\nh.update(payload)\nreturn a.hexdigest()",
		"h=hashes.sha256()\na=h\na.update(payload)\nreturn h.hexdigest()",
		"h=hashes.sha256()\n" + pyDirect, "a=payload\n" + pyDirect,
		"p=bytes(payload)\nreturn hashes.sha256(bytes(p)).hexdigest()",
		"payload=payload\n" + pyDirect, "hashes=payload\nreturn hashes.sha256(hashes).hexdigest()",
		"p=payload\np=bytes(p)\nreturn hashes.sha256(p).hexdigest()", "x=x\nreturn hashes.sha256(x).hexdigest()",
		"x=y=payload\nreturn hashes.sha256(y).hexdigest()", "raw: bytes = payload\nreturn hashes.sha256(raw).hexdigest()",
		"f=hashes.sha256\nreturn f(payload).hexdigest()", "return hashes.sha256(payload).hexdigest",
	} {
		rejectPython(t, body)
	}
}

func TestPythonRejectOtherSyntaxAndEffects(t *testing.T) {
	for _, bad := range []string{
		"", "\n", "DEFER", "VIEW|SHA256|HEX", "return False", "pass", "yield payload", "while True: pass",
		"h=hashes.sha256(payload)", "h=hashes.sha256()\nh.update(payload)",
		pyDirect + "\n\n", " " + pyDirect, pyDirect + " ", pyDirect + "\r\n", pyDirect + "\n" + pyDirect,
		"def f(payload):\n    " + pyDirect,
	} {
		rejectPython(t, bad)
	}
	for _, effect := range []string{
		"\x00", "\r", "\t", "\f", "\v", "\u202e", "\u2028", "\ufeff", "\u00a0", "\\", "# note",
		"# coding: utf-7", "import os", "print(payload)", "global x", "nonlocal x", "x.__dict__ = payload",
		";", "; pass", "raise SystemExit", "if debug:", "await send(payload)", "del payload", "yield 1",
		"@decorate", "payload.release()", "payload[0] = 0", "exec('pass')", "assert False", "breakpoint()",
	} {
		rejectPython(t, effect+pyDirect)
		rejectPython(t, effect+"\n"+pyDirect)
		rejectPython(t, pyDirect+effect)
		rejectPython(t, pyDirect+"\n"+effect)
	}
}

func FuzzPythonBody(f *testing.F) {
	for _, seed := range []string{pyDirect, "", "return False", "v=bytes(payload)\nreturn hashes.sha256(v).hexdigest()",
		"h=hashes.sha256()\nh.update(payload)\nreturn h.hexdigest()"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		copied, err := checkPython(body)
		if err != nil {
			if copied || err != errBody {
				t.Fatal("unexpected copy flag or error detail on rejection")
			}
			return
		}
		if _, err := CheckPython(body, "hashes.sha384", "payload", "sha384"); err == nil {
			t.Fatal("accepted a different constructor")
		}
		rejectPython(t, "payload=payload\n"+body)
		rejectPython(t, body+"\npass")
	})
}
