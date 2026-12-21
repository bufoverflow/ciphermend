package inventory

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIncrementalCoverageAndCallGraph(t *testing.T) {
	root := t.TempDir()
	write(t, root, "digest.go", "package example\nimport \"crypto/sha256\"\nfunc digest(){sha256.Sum256(nil)}")
	write(t, root, "call.go", "package example\nfunc entry(){digest()}")
	write(t, root, "example.ts", "crypto.subtle.digest('SHA-256', data)")
	write(t, root, "requirements.txt", "cryptography==43.0.0")
	var cache SourceCache
	opts := Options{Cache: &cache}
	check := func() Report {
		t.Helper()
		got := scan(t, root, opts)
		want := scan(t, root, Options{Include: opts.Include})
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("cache drift\n%+v\n%+v", got, want)
		}
		return got
	}
	first := check()
	saved := cache.files["digest.go"].graph
	if len(first.Uses) != 2 || saved == nil || len(cache.files) != 3 {
		t.Fatal("missing or overbroad cache")
	}
	first.Uses[0].API = "mutated"
	check()
	if cache.files["digest.go"].graph != saved {
		t.Fatal("unchanged source was reparsed")
	}
	write(t, root, "call.go", "package example\nfunc entry(){}")
	write(t, root, "requirements.txt", "cryptography==43.0.1")
	if got := check(); len(got.Dependencies) != 1 || got.Dependencies[0].Version != "43.0.1" {
		t.Fatal(got.Dependencies)
	}
	if err := os.Remove(filepath.Join(root, "example.ts")); err != nil {
		t.Fatal(err)
	}
	if got := check(); len(got.Uses) != 1 || len(cache.files) != 2 {
		t.Fatal("deleted file retained")
	}
	opts.Full = true
	check()
	if cache.files["digest.go"].graph == saved {
		t.Fatal("full scan reused stale facts")
	}
	opts.Full = false
	opts.Include = func(p string) bool { return p != "digest.go" }
	if got := check(); len(got.Uses) != 0 {
		t.Fatal("excluded source retained")
	}
	if _, ok := cache.files["digest.go"]; ok {
		t.Fatal("excluded cache entry retained")
	}
	opts.Include = nil
	write(t, root, "digest.go", "package")
	if got := check(); got.Coverage.Failed != 1 || len(got.Uses) != 0 {
		t.Fatal("invalid input inherited earlier facts")
	}
	pending := cache.begin(false)
	pending.next["revoked.go"] = sourceFacts{}
	cache.Clear()
	cache.commit(pending)
	if cache.files != nil {
		t.Fatal("revocation raced with cache commit")
	}
}

// Track recall separately from coverage. Each planted file has exactly one
// labeled observation and each negative contains only a comment.
func TestLabeledInventoryRecall(t *testing.T) {
	sources := map[string]string{
		"a.go":    "package a\nimport \"crypto/sha256\"\nfunc h(){sha256.Sum256(nil)}",
		"b.js":    "crypto.subtle.digest('SHA-256',data)",
		"c.ts":    "crypto.subtle.digest('SHA-256',data as Uint8Array)",
		"d.tsx":   "const x=<div/>;crypto.subtle.digest('SHA-256',data)",
		"e.py":    "import hashlib\nhashlib.sha256(data)",
		"f.c":     "SHA256(input,n,output);",
		"g.java":  "MessageDigest.getInstance(\"SHA-256\");",
		"h.cs":    "SHA256.Create();",
		"i.rs":    "Sha256::digest(data);",
		"j.rb":    "Digest::SHA256.hexdigest(data)",
		"k.php":   "<?php hash('sha256',$input);",
		"l.swift": "SHA256.hash(data: data)",
		"m.kt":    "MessageDigest.getInstance(\"SHA-256\")",
		"n.scala": "MessageDigest.getInstance(\"SHA-256\")",
		"o.mm":    "CC_SHA256(data,length,output);",
		"p.dart":  "sha256.convert(data)",
		"q.sh":    "sha256sum file",
		"r.yaml":  "algorithm: SHA-256",
		"s.pem":   "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----",
		"t.html":  "<script>crypto.subtle.digest('SHA-256',x)</script>",
	}
	root := t.TempDir()
	for name, source := range sources {
		write(t, root, name, source)
	}
	for name, source := range map[string]string{"negative.go": "package negative\n// sha256.Sum256(nil)", "negative.js": "// crypto.subtle.digest('SHA-256',data)", "negative.java": "// MessageDigest.getInstance(\"SHA-256\");", "negative.yaml": "# algorithm: SHA-256"} {
		write(t, root, name, source)
	}
	r := scan(t, root, Options{})
	hits := map[string]bool{}
	for _, u := range r.Uses {
		if sources[u.Path] == "" {
			t.Errorf("false positive in %s", u.Path)
			continue
		}
		if u.ID == "" || hits[u.Path] {
			t.Errorf("missing identity or duplicated observation in %s", u.Path)
		}
		hits[u.Path] = true
	}
	t.Logf("planted calls and headers detected %d/%d", len(hits), len(sources))
	if len(hits)*100 < 95*len(sources) || r.Coverage.Failed != 0 {
		t.Fatalf("coverage %v, observed %v", r.Coverage, hits)
	}
}
