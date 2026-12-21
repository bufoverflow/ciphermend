package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var registryNow = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

func newCatalog() Payload {
	return Payload{
		Generation: 42, Expires: registryNow.Add(time.Hour),
		Algorithms: []Algorithm{
			{ID: "SHA-1", Family: "sha1", Replacements: []string{"SHA-256"}, Bytes: 20},
			{ID: "SHA-256", Family: "sha2", Classical: 3, Quantum: 2, Languages: []string{"go", "javascript", "typescript", "c", "cpp", "python"}, Bytes: 32},
		},
		Advisories: []Advisory{{
			ID: "CPA-2026-0001", Algorithm: "SHA-1", State: "confirmed", Priority: "planned",
			Source: "https://example.org/advisories/1", Deadline: "2027-01-01", Effect: "replace",
		}},
	}
}

func catalogKeys(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), key
}

func signedCatalog(t *testing.T, p Payload, key ed25519.PrivateKey) []byte {
	t.Helper()
	data, err := json.Marshal(Envelope{p, ed25519.Sign(key, p.SigningBytes())})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestVerifyAndRotate(t *testing.T) {
	pub, key := catalogKeys(t)
	rotated, next := catalogKeys(t)
	for _, state := range []string{"reported", "confirmed", "withdrawn"} {
		p := newCatalog()
		p.Advisories[0].State = state
		if state == "reported" {
			p.Advisories[0].Effect, p.Advisories[0].Deadline, p.Advisories[0].Priority = "review", "", "now"
		}
		data := signedCatalog(t, p, key)
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, data, "", "  "); err != nil {
			t.Fatal(err)
		}
		r, err := Verify(pretty.Bytes(), pub, registryNow)
		sum := sha256.Sum256(p.SigningBytes())
		if err != nil || r.Generation != p.Generation || r.Digest != hex.EncodeToString(sum[:]) || r.Advisories[0].State != state {
			t.Fatalf("verification lost signed contents %v, %v", r, err)
		}
		if _, err := Verify(data, rotated, registryNow); err == nil {
			t.Fatal("old signer remained valid after key rotation")
		}
		again, err := Verify(signedCatalog(t, p, next), rotated, registryNow)
		if err != nil || again.Digest != r.Digest {
			t.Fatal("payload identity changed across key rotation")
		}
	}
	minimal := Payload{Generation: 1, Expires: registryNow.Add(time.Hour), Algorithms: []Algorithm{{ID: "SHA-256", Classical: 2, Quantum: 2, Family: "sha2"}}}
	if _, err := Verify(signedCatalog(t, minimal, key), pub, registryNow); err != nil {
		t.Fatal(err)
	}
}

func TestRegistryAuthentication(t *testing.T) {
	pub, key := catalogKeys(t)
	p := newCatalog()
	data := signedCatalog(t, p, key)
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	// Sign malformed JSON schemas to ensure an authorized signature cannot
	// override the decoder's required fields or trust boundary.
	signedRaw := func(prefix string, body []byte) []byte {
		sig := base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(prefix), body...)))
		return []byte(`{"payload":` + string(body) + `,"signature":"` + sig + `"}`)
	}
	for name, b := range map[string][]byte{
		"missing":            nil,
		"missing signature":  []byte(`{"payload":` + string(raw) + `}`),
		"tampered":           bytes.ReplaceAll(data, []byte("confirmed"), []byte("withdrawn")),
		"other format":       signedRaw("ciphermend:registry:v2\n", raw),
		"no binding":         signedRaw("", raw),
		"trailing data":      append(bytes.Clone(data), []byte("{}")...),
		"extra envelope key": bytes.Replace(data, []byte("{"), []byte(`{"cmd":1,`), 1),
		"duplicate payload":  bytes.Replace(data, []byte("{"), []byte(`{"payload":{},`), 1),
		"duplicate field":    signedRaw(domain, bytes.Replace(raw, []byte("{"), []byte(`{"generation":1,`), 1)),
		"extra field":        signedRaw(domain, bytes.Replace(raw, []byte("{"), []byte(`{"command":"anything",`), 1)),
		"missing rating":     signedRaw(domain, bytes.Replace(raw, []byte(`"classical":0,`), nil, 1)),
		"case alias":         signedRaw(domain, bytes.Replace(raw, []byte("algorithms"), []byte("ALGORITHMS"), 1)),
		"null rating":        signedRaw(domain, bytes.Replace(raw, []byte(`"quantum":0`), []byte(`"quantum":null`), 1)),
		"out of bounds":      append(bytes.Repeat([]byte(" "), MaxBytes), data...),
	} {
		t.Run(name, func(t *testing.T) {
			if r, err := Verify(b, pub, registryNow); r != nil || err == nil {
				t.Fatal("malformed or untrusted registry accepted")
			}
		})
	}
	for _, root := range []string{"", pub[:len(pub)-1], strings.Repeat("A", 44), base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		if r, err := Verify(data, root, registryNow); r != nil || err == nil {
			t.Fatal("missing or invalid key accepted")
		}
	}
	for _, now := range []time.Time{{}, p.Expires, p.Expires.Add(time.Nanosecond)} {
		if r, err := Verify(data, pub, now); r != nil || err == nil {
			t.Fatal("expired registry accepted")
		}
	}
}

func TestRejectInvalidCatalog(t *testing.T) {
	pub, key := catalogKeys(t)
	for name, edit := range map[string]func(*Payload){
		"generation":         func(p *Payload) { p.Generation = 0 },
		"not UTC":            func(p *Payload) { p.Expires = p.Expires.In(time.FixedZone("other", 3600)) },
		"empty":              func(p *Payload) { p.Algorithms = nil },
		"duplicate ID":       func(p *Payload) { p.Algorithms = append(p.Algorithms, p.Algorithms[0]) },
		"ambiguous ID":       func(p *Payload) { p.Algorithms[0].ID = "sha-1" },
		"family":             func(p *Payload) { p.Algorithms[0].Family = "untrusted\ntext" },
		"classical rating":   func(p *Payload) { p.Algorithms[0].Classical = 4 },
		"quantum rating":     func(p *Payload) { p.Algorithms[0].Quantum = -1 },
		"negative size":      func(p *Payload) { p.Algorithms[0].Bytes = -1 },
		"oversize":           func(p *Payload) { p.Algorithms[0].Bytes = 1<<30 + 1 },
		"invalid language":   func(p *Payload) { p.Algorithms[0].Languages = []string{"*"} },
		"duplicate language": func(p *Payload) { p.Algorithms[0].Languages = []string{"go", "go"} },
		"self":               func(p *Payload) { p.Algorithms[0].Replacements = []string{"SHA-1"} },
		"unknown":            func(p *Payload) { p.Algorithms[0].Replacements = []string{"NOT-IN-CATALOG"} },
		"duplicate target":   func(p *Payload) { p.Algorithms[0].Replacements = []string{"SHA-256", "SHA-256"} },
		"unknown advisory":   func(p *Payload) { p.Advisories[0].Algorithm = "NOT-IN-CATALOG" },
		"duplicate advisory": func(p *Payload) { p.Advisories = append(p.Advisories, p.Advisories[0]) },
		"ID collision":       func(p *Payload) { p.Advisories[0].ID = "SHA-1" },
		"state":              func(p *Payload) { p.Advisories[0].State = "signed" },
		"effect":             func(p *Payload) { p.Advisories[0].Effect = "execute" },
		"deadline":           func(p *Payload) { p.Advisories[0].Deadline = "2026-02-29" },
		"priority":           func(p *Payload) { p.Advisories[0].Priority = "" },
	} {
		t.Run(name, func(t *testing.T) {
			p := newCatalog()
			edit(&p)
			if r, err := Verify(signedCatalog(t, p, key), pub, registryNow); r != nil || err == nil {
				t.Fatal("invalid signed data accepted")
			}
		})
	}
	for _, source := range []string{"", "http://example.org", "https://example.org@host.test/x", "https:///no-host", "https://..", "https://example.org/a)\ntext", "https://example.org/%xx", "file:///tmp/key"} {
		p := newCatalog()
		p.Advisories[0].Source = source
		if r, err := Verify(signedCatalog(t, p, key), pub, registryNow); r != nil || err == nil {
			t.Fatal("invalid source URL accepted")
		}
	}
}

func TestLoadRegistryFile(t *testing.T) {
	pub, key := catalogKeys(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "signed.json")
	link := filepath.Join(dir, "symlink")
	data := signedCatalog(t, newCatalog(), key)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, pub, registryNow); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{dir, link, filepath.Join(dir, "missing")} {
		if _, err := Load(bad, pub, registryNow); err == nil {
			t.Fatal("invalid file path accepted")
		}
	}
	if err := os.Truncate(path, MaxBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, pub, registryNow); err == nil {
		t.Fatal("oversized file accepted")
	}
}
