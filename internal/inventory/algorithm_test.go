package inventory

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestInteropAlgorithm(t *testing.T) {
	r := scan(t, "../../examples/interop", Options{})
	if len(r.Uses) != 1 || len(r.Findings) != 0 {
		t.Fatalf("unexpected example observations %+v", r)
	}
	u := r.Uses[0]
	if u.Algorithm != "HMAC-SHA-256" || u.API != "New" || u.Provider != "crypto/hmac" || u.Purpose != "message authentication" {
		t.Fatalf("unexpected example use %+v", u)
	}
	b, err := CBOM(r)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			Name       string
			Properties []struct{ Name, Value string }
		}
	}
	if err := json.Unmarshal(b, &doc); err != nil || len(doc.Components) != 1 || doc.Components[0].Name != u.Algorithm {
		t.Fatal(string(b), err)
	}
	props := map[string]string{}
	for _, p := range doc.Components[0].Properties {
		props[p.Name] = p.Value
	}
	if props["ciphermend:provider"] != u.Provider || props["ciphermend:api"] != u.API {
		t.Fatal(props)
	}
}

func TestGoAlgorithmImportsAndShadowing(t *testing.T) {
	root := t.TempDir()
	write(t, root, "calls.go", `package calls
import (
  mac "crypto/hmac"
  digest "crypto/sha256"
  large "crypto/sha512"
  "crypto/sha3"
  "crypto/sha1"
  "crypto/md5"
)
func use(key []byte) {
  mac.New(digest.New, key)
  mac.New((large.New384), key)
  f:=digest.New
  mac.New(f, key)
  digest.Sum256(key)
  digest.New224()
  large.New512_256()
  large.Sum384(key)
  sha3.Sum256(key)
  md5.Sum(key)
  sha1.New()
}
func local(digest other,key []byte) { mac.New(digest.New,key);digest.Sum256(key) }
func untrusted(mac other,key []byte) { mac.New(digest.New,key) }
`)
	r := scan(t, root, Options{})
	want := []string{"HMAC-SHA-256", "HMAC-SHA-384", "", "SHA-256", "SHA-224", "SHA-512/256", "SHA-384", "SHA3-256", "MD5", "SHA-1", ""}
	if len(r.Uses) != len(want) || len(r.Findings) != 0 {
		t.Fatalf("unexpected uses %+v", r)
	}
	for i, u := range r.Uses {
		if u.Algorithm != want[i] || u.Provider != "crypto/hmac" && u.Purpose != "hash (intent unknown)" {
			t.Errorf("%d: %+v", i, u)
		}
	}
}

func TestSourceAlgorithmLiterals(t *testing.T) {
	for _, tc := range []struct {
		file, source string
		want         []string
	}{
		{"client.ts", `// createHash("sha256")
import crypto, {createHash, createHmac, pbkdf2Sync} from 'node:crypto'
const x = 'createHmac("sha256", key)'
crypto.createHash("SHA256")
crypto.createHmac('sha512', "SECRET-KEY")
crypto.createCipheriv("aes-256-gcm", key, iv)
crypto.subtle.digest(
    'SHA-256', bytes)
crypto.subtle.sign("Ed25519", key, bytes)
crypto.subtle.verify("HMAC", key, tag, bytes)
crypto.subtle.encrypt({name: "AES-GCM", iv: nonce}, key, bytes)
createHash('sha256' + selector)
createHmac(variable, 'sha1')
createHash("SECRET-ALGORITHM")
pbkdf2Sync('sha256', salt, iterations, size, algorithm)
`, []string{"SHA-256", "HMAC-SHA-512", "AES-256-GCM", "SHA-256", "Ed25519", "HMAC", "AES-GCM", "", "", "", ""}},
		{"server.py", `# hashlib.new('sha256')
hashlib.new('sha3_256', b"SECRET-INPUT")
hashlib.pbkdf2_hmac("sha256", pw, salt, iterations)
hashlib.md5(b"SECRET-INPUT")
hmac.new("sha256", msg, name)
AES.new("aes-256-gcm", mode)
hashlib.new('sha256' if option else 'sha1')
hashlib.new("SECRET-ALGORITHM")
hashlib.new(name)
`, []string{"SHA3-256", "PBKDF2-HMAC-SHA-256", "MD5", "", "", "", "", ""}},
	} {
		t.Run(tc.file, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, tc.file, tc.source)
			r := scan(t, root, Options{})
			if len(r.Uses) != len(tc.want) || len(r.Findings) != 0 {
				t.Fatalf("unexpected observations %+v", r)
			}
			evidence := "possible call by name"
			if tc.file == "client.ts" {
				evidence = "TypeScript AST matched a static module import"
			}
			for i, u := range r.Uses {
				if u.Algorithm != tc.want[i] || !strings.HasPrefix(u.Evidence, evidence) {
					t.Errorf("%d: %+v", i, u)
				}
				j, _ := json.Marshal(u)
				if u.Algorithm == "" && bytes.Contains(j, []byte(`"algorithm":`)) {
					t.Error("dynamic argument must omit algorithm")
				}
			}
			report, _ := json.Marshal(r)
			bom, err := CBOM(r)
			if err != nil || bytes.Contains(report, []byte("SECRET-")) || bytes.Contains(bom, []byte("SECRET-")) {
				t.Fatal("export leaked source or failed", err)
			}
		})
	}
}

func TestNodeKeyPairInventory(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "fixture.mjs", `import {generateKeyPairSync as makePair, encapsulate} from "node:crypto"
makePair('slh-dsa-shake-256f')
makePair('ml-kem-768')
makePair('ml-dsa-65')
makePair('ec')
makePair('not-a-public-key-type')
encapsulate(key)
`)
	r := scan(t, dir, Options{})
	want := []string{"SLH-DSA-SHAKE-256f", "ML-KEM-768", "ML-DSA-65", "EC", "", ""}
	if len(r.Uses) != len(want) {
		t.Fatalf("got %d observations", len(r.Uses))
	}
	for i, u := range r.Uses {
		if u.Algorithm != want[i] {
			t.Errorf("observation %d got %q", i, u.Algorithm)
		}
	}
	if r.Uses[5].Purpose != "key encapsulation" {
		t.Error("missing encapsulation observation")
	}
}
