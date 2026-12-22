package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, name, contents string) {
	t.Helper()
	file := filepath.Join(root, name)
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func scan(t *testing.T, root string, opts Options) Report {
	t.Helper()
	report, err := Scan(t.Context(), root, opts)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

func TestSourceInventoryAndCBOM(t *testing.T) {
	root := t.TempDir()
	write(t, root, "cache.go", `package cache
import (
 digest "crypto/md5"
 "crypto/ed25519"
 "crypto/rand"
)
// digest.Sum(input) in a comment
func CacheKey() { digest.Sum([]byte("SECRET-TEST-INPUT")) }
func Generate(){ ed25519.GenerateKey(rand.Reader) }
func local(digest other){ digest.Sum() }
`)
	write(t, root, "client.ts", "// createHash('comment')\ncrypto.subtle.digest('SHA-256', value)\nconst x='createHmac()'")
	write(t, root, "server.py", "import hashlib\n# hashlib.md5()\nhashlib.pbkdf2_hmac('sha256', pw, salt, i)")
	write(t, root, "native.c", "/* HMAC() */\nRAND_bytes(buf, n);")
	write(t, root, "skip.go", "package main")
	write(t, root, "native.s", "assembly")
	write(t, root, "broken.go", "package")
	if err := os.Symlink(filepath.Join(root, "cache.go"), filepath.Join(root, "link.go")); err != nil {
		t.Fatal(err)
	}
	r := scan(t, root, Options{Include: func(name string) bool { return name != "skip.go" }})
	if len(r.Findings) != 0 || len(r.Uses) != 5 || r.Coverage != (Coverage{Attempted: 5, Completed: 4, Failed: 1, Excluded: 2, Unsupported: 1, TypeScript: 1, Python: 1}) {
		t.Fatalf("unexpected scan %+v", r)
	}
	if u := r.Uses[0]; u.Provider != "crypto/md5" || u.Line != 8 || u.Consumer != "CacheKey" || u.Purpose != "hash (intent unknown)" {
		t.Fatal(u)
	}
	for i, want := range []string{"hash (intent unknown)", "key generation", "hash (intent unknown)", "randomness", "key derivation"} {
		if r.Uses[i].Purpose != want {
			t.Fatal(r.Uses[i])
		}
	}
	if !strings.Contains(strings.Join(r.Gaps, "\n"), "assembly") {
		t.Fatal(r.Gaps)
	}
	bom, err := CBOM(r)
	if err != nil {
		t.Fatal(err)
	}
	repeated, _ := CBOM(r)
	if !bytes.Equal(bom, repeated) || bytes.Contains(bom, []byte("SECRET-TEST-INPUT")) {
		t.Fatal("unstable output or exposed source")
	}
	var out struct {
		BomFormat, SpecVersion string
		Components             []struct {
			Type             string
			Ref              string `json:"bom-ref"`
			CryptoProperties struct{ AssetType string }
		}
	}
	if json.Unmarshal(bom, &out) != nil || out.SpecVersion != "1.7" || out.BomFormat != "CycloneDX" || len(out.Components) != 5 {
		t.Fatal(string(bom))
	}
	seen := map[string]bool{}
	for _, c := range out.Components {
		if c.Type != "cryptographic-asset" || c.Ref == "" || seen[c.Ref] || c.CryptoProperties.AssetType != "algorithm" {
			t.Fatal(c)
		}
		seen[c.Ref] = true
	}
}

func TestManifestResolution(t *testing.T) {
	root := t.TempDir()
	write(t, root, "nested/go.mod", manifest)
	write(t, root, "go.sum", "golang.org/x/crypto v0.99.0 h1:fakesum\n")
	write(t, root, "requirements.txt", "cryptography==40.0.0\nother>=2\nhttps://test.in.invalid/private\n")
	write(t, root, "package-lock.json", `{"lockfileVersion":3,"packages":{"":{"dependencies":{"pkg":"^1.0.0"}},"node_modules/pkg":{"version":"1.1.0"}}}`)
	r := scan(t, root, Options{})
	if len(r.Dependencies) != 3 || r.Dependencies[0].Resolved || !r.Dependencies[1].Resolved || r.Dependencies[2].Resolved {
		t.Fatal(r.Dependencies)
	}
	opts := Options{Catalog: catalog, GoList: func(_ context.Context, dir string) ([]byte, error) {
		if dir != "nested" {
			t.Fatal(dir)
		}
		return []byte(`{"Main":true,"Path":"example.org/demo"}
{"Path":"golang.org/x/crypto","Version":"v0.35.0"}
{"Path":"example.org/transitive","Version":"v1.0.0"}`), nil
	}}
	r = scan(t, root, opts)
	if len(r.Dependencies) != 4 || len(r.Findings) != 0 {
		t.Fatal(r)
	}
	d := r.Dependencies[1]
	if !d.Resolved || d.Version != "v0.35.0" || d.Requirement != "v0.31.0" {
		t.Fatal(d)
	}
	opts.GoList = func(context.Context, string) ([]byte, error) {
		return []byte(`{"Path":"golang.org/x/crypto","Version":"v0.35.0"}`), nil
	}
	r = scan(t, root, opts)
	if len(r.Findings) != 1 || r.Findings[0].Resolved {
		t.Fatal("untrusted partial graph", r)
	}
}

func TestCanceledAndLarge(t *testing.T) {
	root := t.TempDir()
	write(t, root, "oversized.go", strings.Repeat(" ", maxFile+1))
	r := scan(t, root, Options{})
	if r.Coverage.Failed != 1 {
		t.Fatal(r.Coverage)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := Scan(ctx, root, Options{}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
