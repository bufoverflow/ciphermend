package inventory

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestGoContextCallersAndCache(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "lib/hash.go", `package lib
import "crypto/sha256"
func digest(x []byte) { sha256.Sum256(x); sha256.Sum224(x) }
`)
	write(t, dir, "lib/caller.go", `package lib
func entry() { wrapper("PRIVATE") }
func wrapper(input string) { digest([]byte(input)); digest(nil) }
func shadow(digest func()) { digest() }
`)
	write(t, dir, "unrelated.go", "package lib; func other(){ digest(nil) }")
	write(t, dir, "lib/excluded.go", "package lib; func excluded(){ digest(nil) }")
	opts := Options{Include: func(p string) bool { return p != "lib/excluded.go" }}
	r := scan(t, dir, opts)
	if len(r.Contexts) != 1 || r.graph != nil {
		t.Fatal("expected exactly one consumer and no retained planner", r.Contexts)
	}
	c := r.Contexts[0]
	if c.Truncated || !reflect.DeepEqual(c.Uses, []int{0, 1}) || len(c.Edges) != 2 ||
		c.Edges[0].Callee != c.Root || c.Edges[1].Callee != c.Edges[0].Caller {
		t.Fatalf("wrong graph %+v", c)
	}
	encoded, err := json.Marshal(c)
	if err != nil || strings.Contains(string(encoded), "PRIVATE") || strings.Contains(string(encoded), "wrapper") || strings.Contains(string(encoded), "lib/") {
		t.Fatal("exposed private context")
	}
	if again := scan(t, dir, opts).Contexts; !reflect.DeepEqual(again, r.Contexts) {
		t.Fatal("unstable context")
	}
	// Earlier unrelated observations shift indexes but not this chunk's content.
	write(t, dir, "first.go", `package lib; import "crypto/rand"; func random(){rand.Read(nil)}`)
	next := scan(t, dir, opts).Contexts[1]
	if next.ID != c.ID || next.Digest != c.Digest || next.Uses[0] != 1 {
		t.Fatal("unrelated changes invalidated context", next)
	}
	write(t, dir, "lib/hash.go", `package lib
import "crypto/sha256"
func unrelated() {}
func digest(x []byte) { sha256.Sum256(x); sha256.Sum224(x) }
`)
	moved := scan(t, dir, opts)
	if moved.Contexts[1].Digest != c.Digest || moved.Uses[1].Line != 4 {
		t.Fatal("line movement changed the cache input or lost the current position", moved)
	}
	write(t, dir, "lib/caller.go", `package lib
func entry() { wrapper("CHANGED") }
func wrapper(input string) { digest([]byte(input)); digest(nil) }
`)
	changed := scan(t, dir, opts).Contexts[1]
	if changed.ID != c.ID || changed.Digest == c.Digest {
		t.Fatal("caller change did not invalidate exactly the context content", changed)
	}
}

func TestScriptContextCallers(t *testing.T) {
	for _, file := range []string{"a.js", "a.ts", "a.tsx"} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			typ := ""
			if file != "a.js" {
				typ = ":Uint8Array"
			}
			input := fmt.Sprintf(`
function protect(input%s){ return crypto.subtle.digest("SHA-256",input) }
const wrap = (x%s) => protect(x)
export function call(){ return wrap(new Uint8Array(17)) }
function unused(protect){ protect(42) }
`, typ, typ)
			write(t, dir, file, input)
			r := scan(t, dir, Options{})
			if len(r.Contexts) != 1 || len(r.Contexts[0].Edges) != 2 {
				t.Fatalf("missing direct callers or shadowed call included: %+v", r)
			}
			c := r.Contexts[0]
			if c.Edges[0].Callee != c.Root || c.Edges[1].Callee != c.Edges[0].Caller || c.Truncated {
				t.Fatal("bad caller order", c)
			}
			write(t, dir, file, strings.Replace(input, "17", "19", 1))
			next := scan(t, dir, Options{}).Contexts[0]
			if next.Digest == c.Digest || next.ID != c.ID {
				t.Fatal("caller edits must invalidate context", next)
			}
		})
	}
}

func TestAnonymousAndInvalidatedCalls(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.js", `
let checksum = () => crypto.randomUUID()
checksum = somethingElse
function misleading(){checksum()}
[1].map(() => crypto.randomUUID())
[2].map(() => crypto.randomUUID())
`)
	r := scan(t, dir, Options{})
	if len(r.Contexts) != 3 || r.Contexts[1].Root == r.Contexts[2].Root || len(r.Contexts[0].Edges) != 0 {
		t.Fatal("ambiguous function attribution", r.Contexts)
	}
}

func TestContextBounds(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "client.js", "function hash(){"+strings.Repeat("crypto.randomUUID();", maxContextUses+1)+"}\n"+
		"function a(){hash()} function b(){a()} function c(){b()} function d(){c()}")
	r := scan(t, dir, Options{})
	if len(r.Contexts) != 2 || len(r.Contexts[0].Uses) != maxContextUses || len(r.Contexts[1].Uses) != 1 || r.Contexts[0].ID == r.Contexts[1].ID {
		t.Fatal("chunks did not partition observations", r.Contexts)
	}
	for _, c := range r.Contexts {
		if !c.Truncated || len(c.Edges) != maxContextDepth || c.Root != r.Contexts[0].Root {
			t.Fatal("caller expansion not bounded", c)
		}
	}
	if !strings.Contains(strings.Join(r.Gaps, " "), "partial chunks") {
		t.Fatal("missing coverage warning")
	}
	write(t, dir, "client.js", "function hash(){hash();crypto.randomUUID()}")
	c := scan(t, dir, Options{}).Contexts[0]
	if c.Truncated || len(c.Edges) != 1 || c.Edges[0].Caller != c.Root || c.Edges[0].Callee != c.Root {
		t.Fatal("recursive caller must terminate", c)
	}
}

func TestContextCapsKeepInventory(t *testing.T) {
	dir := t.TempDir()
	var input strings.Builder
	input.WriteString("package p\nimport \"crypto/rand\"\n")
	for i := 0; i < maxContextChunks+1; i++ {
		fmt.Fprintf(&input, "func F%d(){rand.Read(nil)}\n", i)
	}
	for i := 0; i < maxContextEdges+1; i++ {
		fmt.Fprintf(&input, "func C%d(){F0()}\n", i)
	}
	write(t, dir, "wide.go", input.String())
	r := scan(t, dir, Options{})
	if !r.ContextsTruncated || len(r.Uses) != maxContextChunks+1 || len(r.Contexts) != maxContextChunks ||
		len(r.Contexts[0].Edges) != maxContextEdges || !r.Contexts[0].Truncated ||
		!strings.Contains(strings.Join(r.Gaps, "\n"), "Context chunk limit") {
		t.Fatal("context cap hid inventory rows or omitted the limit warning")
	}
}

func TestContextInlineScriptIsolation(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "page.html", `<script>function id(){crypto.randomUUID()} id()</script>
<script>function id(){crypto.randomUUID()}</script>`)
	r := scan(t, dir, Options{})
	if len(r.Contexts) != 2 || r.Contexts[0].Root == r.Contexts[1].Root ||
		len(r.Contexts[0].Edges) != 1 || len(r.Contexts[1].Edges) != 0 || r.Uses[r.Contexts[1].Uses[0]].Line != 2 {
		t.Fatal("inline scripts must keep separate lexical scopes", r)
	}
}
