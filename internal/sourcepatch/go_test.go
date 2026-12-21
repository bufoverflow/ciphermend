package sourcepatch

import (
	"go/format"
	"strings"
	"testing"
)

const (
	goCreate  = "mac := hmac.New(sha256.New, key)"
	goWrite   = "mac.Write(message)"
	goReturn  = "return mac.Sum(nil)"
	goDirect  = goCreate + "\n" + goWrite + "\n" + goReturn
	goAliased = `secret := key
input := message
stream := hmac.New(sha256.New, secret)
writer := stream
_, _ = writer.Write(input)
state := stream
tag := state.Sum(nil)
raw := tag
return raw`
)

func checkGo(body string) error {
	return CheckGo(body, "hmac", "sha256", "key", "message")
}

func rejectGo(t *testing.T, body string) {
	t.Helper()
	if err := checkGo(body); err != errGoBody {
		t.Fatalf("expected generic rejection, got %v", err)
	}
}

func TestGoSourceBodies(t *testing.T) {
	long := strings.Repeat("x", 80)
	for name, body := range map[string]string{
		"direct":                goDirect,
		"aliases":               goAliased,
		"discard write results": strings.Replace(goDirect, goWrite, "_, _ = "+goWrite, 1),
		"alternate layout":      "\tstate:=hmac.New(sha256.New,key); state.Write(message);return state.Sum(nil);\n",
		"multiline call":        "m := hmac.New(\n\tsha256.New,\n\tkey,\n)\nm.Write(message)\nreturn m.Sum(nil)",
		"assigned result":       strings.Replace(goDirect, goReturn, "signature := mac.Sum(nil)\nreturn signature", 1),
		"max body":              strings.Repeat(" ", MaxBody-len(goDirect)) + goDirect,
		"max local":             strings.NewReplacer("mac :=", long+" :=", "mac.Write", long+".Write", "mac.Sum", long+".Sum").Replace(goDirect),
	} {
		t.Run(name, func(t *testing.T) {
			if err := checkGo(body); err != nil {
				t.Fatal(err)
			}
			// The same proposal must be accepted after Go formatting.
			src := "package p\nfunc RawTag(key, message []byte) []byte {\n" + body + "\n}"
			formatted, err := format.Source([]byte(src))
			if err != nil {
				t.Fatal(err)
			}
			normalized := string(formatted)
			if err := checkGo(normalized[strings.IndexByte(normalized, '{')+1 : strings.LastIndexByte(normalized, '}')]); err != nil {
				t.Fatal("Go formatting changed the decision")
			}
		})
	}
}

func TestGoRepositoryBindings(t *testing.T) {
	const body = "tagger := auth.New(digest.New, secret)\ntagger.Write(payload)\nreturn tagger.Sum(nil)"
	if err := CheckGo(body, "auth", "digest", "secret", "payload"); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][4]string{
		{"hmac", "digest", "secret", "payload"},
		{"auth", "sha256", "secret", "payload"},
		{"auth", "digest", "payload", "secret"},
		{"auth", "digest", "secret", "message"},
		{"auth", "auth", "secret", "payload"},
		{"auth", "secret", "secret", "payload"},
		{"auth", "digest", "secret", "secret"},
	} {
		if err := CheckGo(body, bad[0], bad[1], bad[2], bad[3]); err != errGoBody {
			t.Fatal("accepted different bindings")
		}
	}
	long := strings.Repeat("x", 80)
	if !ValidGoBindings(long, "sha2", "_secret", "msg_") {
		t.Fatal("rejected valid ASCII bindings")
	}
	for _, name := range []string{"", "_", "init", "0x", "é", "hmac.New", "\u202e", "name\n", "\x00", "a b",
		"if", "func", "range", "nil", "true", "false", "byte", "any", "uintptr", "append", "min", "iota", "error", "string", long + "x"} {
		for i := range 4 {
			names := [4]string{"auth", "digest", "secret", "payload"}
			names[i] = name
			if ValidGoBindings(names[0], names[1], names[2], names[3]) {
				t.Errorf("accepted invalid name %q in slot %d", name, i)
			}
		}
	}
}

func TestGoRejectCapabilities(t *testing.T) {
	for name, statement := range map[string]string{
		"comment":              "// harmless",
		"directive":            "//go:linkname f g",
		"line directive":       "//line forged.go:1",
		"block comment":        "/* text */",
		"newline injection":    "}\nfunc fake(){",
		"returning input":      "return key",
		"logging":              "println(key)",
		"goroutine":            "go sink(message)",
		"defer":                "defer sink(key)",
		"branch":               "goto done",
		"loop":                 "for {}",
		"condition":            "if true { panic(key) }",
		"function":             "f := func() {}",
		"reflection":           "reflect.ValueOf(message)",
		"network":              "http.Get(secret)",
		"environment":          "os.Getenv(key)",
		"index":                "message[0] = 1",
		"slice":                "key = key[:1]",
		"mutation":             "copy(message, key)",
		"reassignment":         "message = key",
		"new name":             "dead := key",
		"var":                  "var x = key",
		"const":                "const x = 0",
		"string":               "text := \"secret\"",
		"escaped":              "\\u0061",
		"oversized":            strings.Repeat(" ", MaxBody-len(goDirect)),
		"NUL":                  "\x00",
		"carriage return":      "\r",
		"Unicode":              "\u202e",
		"non-ASCII identifier": "h\u0430sh := key",
		"model fence":          "\x60\x60\x60go",
		"model prose":          "Here is the fix",
	} {
		t.Run(name, func(t *testing.T) {
			rejectGo(t, statement+"\n"+goDirect)
			rejectGo(t, goDirect+"\n"+statement)
		})
	}
	for _, name := range []string{"hmac", "sha256", "key", "message", "nil", "byte", "len", "panic", "init", "_", strings.Repeat("x", 81)} {
		rejectGo(t, strings.NewReplacer("mac :=", name+" :=", "mac.Write", name+".Write", "mac.Sum", name+".Sum").Replace(goDirect))
	}
}

func TestGoRejectControlAndDataFlow(t *testing.T) {
	for _, body := range []string{
		"", " ", "DEFER", "return", "return nil", "return 0", "return key", "return f()", goCreate,
		"return (", "return " + strings.Repeat("(", MaxBody-8),
		"mac := hmac.New(sha256.New, key)\nreturn mac.Sum(nil)",
		// A model preflight incorrectly expected hmac.New to return two values.
		"h, _ := hmac.New(sha256.New, key)\nh.Write(message)\nresult := h.Sum(nil)\nreturn result",
		"writer := mac\n" + goDirect,
		goDirect + "\nreturn mac.Sum(nil)",
		goCreate + "\nother := hmac.New(sha256.New, key)\nother.Write(message)\nreturn mac.Sum(nil)",
		goCreate + "\nalias := mac\n" + goWrite + "\nalias.Write(message)\n" + goReturn,
		goCreate + "\nalias := mac\n" + goWrite + "\nx := alias.Sum(nil)\n" + goReturn,
		goCreate + "\n" + goWrite + "\nx := mac.Sum(nil)\n" + goWrite + "\nreturn x",
		goCreate + "\n" + goWrite + "\nx := mac.Sum(nil)\nreturn key",
		"k := message\nm := key\nmac := hmac.New(sha256.New, k)\nmac.Write(m)\n" + goReturn,
		"unused := key\n" + goDirect,
		"mac := key\n" + goDirect,
		"key := message\n" + goDirect,
		"sum := nil\n" + goDirect,
		"factory := hmac.New\n" + goDirect,
		"call := sha256.New\n" + goDirect,
	} {
		rejectGo(t, body)
	}
	for _, tc := range []struct {
		target       string
		alternatives []string
	}{
		{goCreate, []string{
			"mac = hmac.New(sha256.New, key)",
			"a, mac := key, hmac.New(sha256.New, key)",
			"mac := hmac.New(sha256.New, key), message",
			"mac := foreign",
			"mac := key",
			"mac := hmac.New",
			"mac := hmac.New(sha256.New, message)",
			"mac := hmac.New(sha256.New, key...)",
			"mac := hmac.New(sha256.New)",
			"mac := hmac.New(sha256.New(), key)",
			"mac := hmac.New(sha256.New, key, message)",
			"mac := hmac.New(sha256.Other, key)",
			"mac := hmac.New(other.New, key)",
			"mac := other.New(sha256.New, key)",
			"mac := hmac.New(sha256.New, fetch(key))",
			"mac := hmac.New(sha256.New, key.value)",
			"mac := hmac.New(sha256.New, nil)",
			"mac := New(sha256.New,key)",
			"mac := hmac.Other(sha256.New,key)",
			"mac := hmac.New(factory,key)",
		}},
		{goWrite, []string{
			"mac.Write(key)",
			"mac.Write()",
			"mac.Write(message...)",
			"mac.Write(message, message)",
			"mac.Write(convert(message))",
			"other.Write(message)",
			"mac.Reset()",
			"mac.Sum(nil)",
			"mac.Write",
			"mac",
			"done: mac.Write(message)",
			"mac.Write(message); mac.Write(message)",
			"n, _ := mac.Write(message)",
			"_, err = mac.Write(message)",
			"_, _ := mac.Write(message)",
			"_ = mac.Write(message)",
			"_, _ = leak(message)",
			"mac := message",
			"mac = message",
			"_, _ = message, key",
		}},
		{goReturn, []string{
			"return mac",
			"return message",
			"return message, mac.Sum(nil)",
			"return mac.Sum(message)",
			"return mac.Sum(key)",
			"return mac.Sum()",
			"return mac.Sum(nil...)",
			"return mac.Sum(nil, nil)",
			"return mac.Sum(append(key, message))",
			"return unrelated.Sum(nil)",
			"return hex.EncodeToString(mac.Sum(nil))",
			"return mac.Sum(nil)[:16]",
			"return append(mac.Sum(nil), key...)",
			"return sha256.Sum256(message)",
			"return mac.Sum(nil); panic(key)",
		}},
	} {
		for _, replacement := range tc.alternatives {
			rejectGo(t, strings.Replace(goDirect, tc.target, replacement, 1))
		}
	}
}

func TestGoStatementBound(t *testing.T) {
	const chain = "a:=key;b:=a;c:=b;d:=c;e:=d;f:=e;g:=f;h:=g;i:=h;"
	if err := checkGo(chain + strings.Replace(goDirect, "key", "i", 1)); err != nil {
		t.Fatal(err)
	}
	rejectGo(t, chain+"j:=i;"+strings.Replace(goDirect, "key", "j", 1))
}

func FuzzCheckGo(f *testing.F) {
	for _, body := range []string{goDirect, goAliased, strings.Replace(goDirect, "mac.Write", "_, _ = mac.Write", 1), "", "DEFER", "return nil", strings.Repeat("(", MaxBody), "return\x00", "panic(key)"} {
		f.Add(body)
	}
	f.Fuzz(func(t *testing.T, body string) {
		err := checkGo(body)
		if err != nil {
			if err != errGoBody {
				t.Fatal("source rejection leaked a diagnostic")
			}
			return
		}
		if checkGo(body) != nil || CheckGo(body, "sha256", "hmac", "key", "message") == nil || CheckGo(body, "hmac", "sha256", "message", "key") == nil {
			t.Fatal("unstable validation or changed binding accepted")
		}
		rejectGo(t, body+"\nreturn nil")
		rejectGo(t, "println(key)\n"+body)
		rejectGo(t, body+"\n//go:generate unwanted")
	})
}
