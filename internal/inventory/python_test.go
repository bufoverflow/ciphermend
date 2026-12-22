package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func pythonUses(t *testing.T, source string, want ...string) []Use {
	t.Helper()
	root := t.TempDir()
	write(t, root, "app.py", source)
	r := scan(t, root, Options{})
	if r.Coverage != (Coverage{Attempted: 1, Completed: 1, Python: 1}) || len(r.Findings) != 0 || len(r.Uses) != len(want) {
		t.Fatalf("unexpected scan %+v", r)
	}
	for i, u := range r.Uses {
		if u.ID == "" || u.Language != "Python" || u.Evidence != "Python AST matched a static import" || u.Path != "app.py" || u.Line < 1 || u.Column < 1 || u.Algorithm != want[i] {
			t.Errorf("use %d want %q got %+v", i, want[i], u)
		}
	}
	checkPythonExport(t, r)
	return r.Uses
}

func checkPythonExport(t *testing.T, r Report) {
	t.Helper()
	report, err := json.Marshal(r)
	bom, errBOM := CBOM(r)
	if err != nil || errBOM != nil || bytes.Contains(report, []byte("PRIVATE")) || bytes.Contains(bom, []byte("PRIVATE")) {
		t.Fatal("invalid export or sensitive literal in Python report")
	}
}

func TestPythonImportsConsumersAndPosition(t *testing.T) {
	uses := pythonUses(t, `import hashlib as h
from hashlib import sha384 as large
from hmac import digest as tag
from secrets import token_bytes
import os, random, ssl
alias = h.sha256
def fingerprint(chunk: memoryview) -> str:
    return alias(chunk.obj).hexdigest()
class Session:
    async def issue(self):
        return tag(b"PRIVATE-KEY", data, "sha3_256"), token_bytes(8)
def nested():
    from hmac import new
    return new(key, data, digestmod=large)
[large(data) for data in samples]
os.urandom(16)
random.getrandbits(64)
ssl.create_default_context()
h.new(name="SHA-512")
h.pbkdf2_hmac("sha256", b"PRIVATE", salt, rounds)
h.scrypt(pw, salt=salt, n=n, r=r, p=p)
h.file_digest(stream, "blake2b")
h.shake_128(data)
`, "SHA-256", "HMAC-SHA3-256", "", "HMAC-SHA-384", "SHA-384", "", "MT19937", "TLS",
		"SHA-512", "PBKDF2-HMAC-SHA-256", "scrypt", "BLAKE2b", "SHAKE128")
	if u := uses[0]; u.Provider != "hashlib" || u.API != "sha256" || u.Line != 8 || u.Column != 12 || u.Consumer != "fingerprint" || u.Purpose != "hash (intent unknown)" {
		t.Fatal(u)
	}
	if u := uses[1]; u.Provider != "hmac" || u.API != "digest" || u.Consumer != "Session.issue" || u.Purpose != "message authentication" {
		t.Fatal(u)
	}
	if uses[2].Purpose != "randomness" || uses[3].Consumer != "nested" || uses[4].Consumer != "module initialization" || uses[7].Purpose != "transport security" || uses[9].Purpose != "key derivation" {
		t.Fatal(uses)
	}
}

func TestPythonCryptography(t *testing.T) {
	uses := pythonUses(t, `from cryptography.hazmat.primitives import hashes as H, hmac
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as G, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, x25519
from cryptography.hazmat.primitives.kdf import hkdf
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
H.Hash(H.SHA256())
hmac.HMAC(key, H.SHA384())
Cipher(algorithms.AES(key), modes.GCM(iv))
G(b"PRIVATE-KEY")
G.generate_key(bit_length=128)
ChaCha20Poly1305(key)
rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec.generate_private_key(curve)
ec.ECDSA(H.SHA256())
ed25519.Ed25519PrivateKey.generate()
x25519.X25519PrivateKey.generate()
hkdf.HKDF(algorithm=H.SHA512(), length=42, salt=salt, info=info)
PBKDF2HMAC(H.SHA256(), length, salt, n)
x509.load_pem_x509_certificate(b"PRIVATE-CERT")
Fernet(key)
TripleDES(key)
`, "SHA-256", "HMAC-SHA-384", "SHA-384", "AES-GCM", "AES", "AES-GCM", "AES-GCM", "ChaCha20-Poly1305", "RSA", "EC", "ECDSA", "SHA-256", "Ed25519", "X25519", "HKDF-SHA-512", "SHA-512", "PBKDF2-HMAC-SHA-256", "SHA-256", "X.509", "Fernet", "3DES")
	if uses[5].Provider != "cryptography.hazmat.primitives.ciphers.aead" || uses[5].API != "AESGCM" || uses[6].Purpose != "key generation" || uses[8].Purpose != "key generation" {
		t.Fatal(uses)
	}
}

func TestPythonCryptoProviders(t *testing.T) {
	pythonUses(t, `from Crypto.Cipher import AES as block
from Crypto.Hash import HMAC, SHA256 as digest
from Cryptodome.Cipher import ChaCha20_Poly1305
import Cryptodome.Hash.SHA3_512
import Cryptodome.PublicKey.RSA
from bcrypt import hashpw
from argon2 import PasswordHasher
from nacl.signing import SigningKey
from nacl.secret import SecretBox
from nacl.pwhash.argon2id import kdf
from passlib.hash import pbkdf2_sha256
import jwt
from jose import jwt as jose
block.new(b"PRIVATE", block.MODE_GCM)
block.new(key, mode=block.MODE_CBC)
block.new(key, mode=h.MODE_CBC)
digest.new()
HMAC.new(key, digestmod=digest)
ChaCha20_Poly1305.new(key=k)
Cryptodome.Hash.SHA3_512.new()
Cryptodome.PublicKey.RSA.generate(2048)
hashpw(pw, salt)
PasswordHasher()
SigningKey.generate()
SecretBox(key)
kdf(size, pw, salt)
pbkdf2_sha256.verify(pw, hash)
jwt.encode(payload, key, algorithm="RS256")
jose.decode(token, key, algorithms=["EdDSA"])
`, "AES-GCM", "AES-CBC", "AES", "SHA-256", "HMAC-SHA-256", "ChaCha20-Poly1305", "SHA3-512", "RSA", "bcrypt", "Argon2", "Ed25519", "XSalsa20-Poly1305", "argon2id", "PBKDF2-HMAC-SHA-256", "RS256", "EdDSA")
}

func TestPythonDynamicArgumentsAndSensitiveData(t *testing.T) {
	pythonUses(t, `import hashlib
import hmac
import jwt
from Crypto.Cipher import AES
value="PRIVATE" # hashlib.sha256()
text = """hashlib.sha1(b'PRIVATE')"""
hashlib.new("PRIVATE-ALGORITHM")
hashlib.new("sha" + suffix)
hashlib.new(f"sha{size}")
hashlib.new(*names, name="sha256")
hashlib.pbkdf2_hmac(algorithm, b"sha1", salt, n)
hmac.new(b"sha256", b"sha1", dynamic)
hmac.digest("sha256", "sha256", digest="PRIVATE")
hmac.new(key, digestmod=hashlib.sha256, **params)
jwt.encode({"key":"PRIVATE"}, "HS256", algorithm="PRIVATE")
jwt.decode("PRIVATE", key, algorithms=["HS256","RS256"])
AES.new("aes-256-gcm", unknown)
hashlib.PRIVATE_API(data)
getattr(hashlib, "md5")(data)
__import__("PRIVATE").md5(data)
`, "", "", "", "", "", "", "", "", "", "", "AES")
}

func TestPythonAliasingAndShadowing(t *testing.T) {
	pythonUses(t, `import hashlib as h
from local import helper
digest = h.sha512
unknown = helper.sha512
def nested(h, data):
    import hashlib as helper
    unknown(data)
    return digest(data)
`, "SHA-512")
	pythonUses(t, `import hashlib as h
from hashlib import sha256 as checksum
from app import hashlib
from . import hmac
hashlib.md5(data)
hmac.digest(key, data, "sha512")
def local(h):
    h.sha1(data)
def later():
    h.sha256(data)
    h = helper()
def rebind():
    from hashlib import sha1
    sha1 = helper
    sha1(data)
def nested():
    def checksum(data): return data
    return checksum(data)
def inner():
    if condition:
        import hashlib as h
    h.sha1(data)
def shadow():
    try:
        pass
    except Exception as h:
        h.sha256(data)
def patched():
    import hashlib as lib
    lib.sha1 = custom
    return lib.sha1(data)
def delayed():
    [1 for x in args if (h := x)]
    h.sha256(data)
def caller():
    return (lambda h: h.sha256(data))(other)
[h.sha256(data) for h in objects]
for checksum in functions:
    checksum(data)
h.sha384(data)
`, "SHA-384")
	pythonUses(t, "from hashlib import *\nhashlib.md5(data)\nmd5(data)\n")
}

func TestPythonIsolationNeverExecutesSource(t *testing.T) {
	root := t.TempDir()
	sentinel := filepath.Join(root, "executed")
	probe := fmt.Sprintf("open(%q, 'w').close()\n", sentinel)
	for _, mod := range []string{"sitecustomize", "usercustomize", "ast", "json", "hashlib"} {
		write(t, root, mod+".py", probe)
	}
	fake := filepath.Join(root, "python3")
	write(t, root, "python3", "#!/bin/sh\ntouch '"+sentinel+"'\n")
	if err := os.Chmod(fake, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PYTHONPATH", root)
	t.Setenv("PYTHONHOME", root)
	t.Setenv("PYTHONSTARTUP", filepath.Join(root, "ast.py"))
	t.Setenv("PATH", root)
	t.Chdir(root)
	write(t, root, "subject.py", probe+"import hashlib as d\n@run()\ndef call(x=run()): return d.sha256(x)\n")
	r := scan(t, root, Options{})
	if r.Coverage.Python != 6 || r.Coverage.Failed != 0 || len(r.Uses) != 1 || r.Uses[0].Algorithm != "SHA-256" {
		t.Fatal(r)
	}
	if _, err := os.Stat(sentinel); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("scanning ran an untrusted executable or module")
	}
	if _, err := os.Stat(filepath.Join(root, "__pycache__")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("scanner wrote bytecode")
	}
}

func TestPythonParserFailureAndRecovery(t *testing.T) {
	root := t.TempDir()
	for name, src := range map[string]string{
		"broken.py":   "import hashlib\nhashlib.md5(b'PRIVATE'\n",
		"codec.py":    "# coding: unicode_escape\nimport hashlib\nhashlib.md5(data)\n",
		"invalid.py":  "hashlib.sha1('\xff')",
		"nul.py":      "hashlib.sha1()\x00\n",
		"stub.pyi":    "import hashlib\nx=hashlib.md5()",
		"window.pyw":  "\xef\xbb\xbfimport hashlib as h\r\nx = 'é'; h.sha512(data)\r\n",
		"wildcard.py": "from other import *\nhashlib.sha1(data)\n",
		"z.py":        "from hashlib import sha384\nsha384(data)",
	} {
		write(t, root, name, src)
	}
	var cache SourceCache
	r := scan(t, root, Options{Cache: &cache})
	if r.Coverage != (Coverage{Attempted: 7, Completed: 3, Failed: 4, Excluded: 1, Python: 7}) || len(cache.files) != 3 || len(r.Uses) != 2 || r.Uses[0].Column != 11 || r.Uses[0].Line != 2 || r.Uses[1].Algorithm != "SHA-384" {
		t.Fatalf("malformed input must not become valid or poison the following parser frame: %+v", r)
	}
	checkPythonExport(t, r)
	if gaps := strings.Join(r.Gaps, "\n"); !strings.Contains(gaps, "stubs excluded") || !strings.Contains(gaps, "wildcard") {
		t.Fatal(gaps)
	}
}

func TestPythonContextsAndCache(t *testing.T) {
	root := t.TempDir()
	const app = `import hashlib as h
def digest(chunk):
    return h.sha256(chunk).digest()
def sign(data):
    return digest(data)
def root(data):
    return sign(data)
def other(digest):
    return digest(data)
`
	write(t, root, "app.py", app)
	var cache SourceCache
	opts := Options{Cache: &cache}
	r := scan(t, root, opts)
	if len(r.Contexts) != 1 || len(r.Contexts[0].Edges) != 2 || len(r.Contexts[0].Uses) != 1 || r.Contexts[0].Uses[0] != 0 || r.ContextsTruncated {
		t.Fatal(r)
	}
	saved := cache.files["app.py"].graph
	if got := scan(t, root, opts); !reflect.DeepEqual(r, got) || saved == nil || cache.files["app.py"].graph != saved {
		t.Fatal("incremental scan lost same-file callers")
	}
	write(t, root, "app.py", "# note\n"+app)
	next := scan(t, root, opts)
	if !reflect.DeepEqual(next.Contexts, r.Contexts) || next.Uses[0].ID != r.Uses[0].ID {
		t.Fatal("line shift changed context or observation identity")
	}
	write(t, root, "app.py", strings.Replace(app, "return sign(data)", "return sign(data[2:])", 1))
	next = scan(t, root, opts)
	if next.Contexts[0].Digest == r.Contexts[0].Digest || next.Contexts[0].ID != r.Contexts[0].ID {
		t.Fatal("caller edit failed to invalidate context")
	}
	write(t, root, "app.py", app+"def bad(\n")
	next = scan(t, root, opts)
	if len(next.Uses) != 0 || next.Coverage.Failed != 1 || len(cache.files) != 0 {
		t.Fatal("failed parse reused stale facts")
	}
}

func TestPythonParserLimitsAndFallback(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	p := startPython(ctx)
	defer p.close()
	if p.cmd == nil {
		t.Fatal("missing CPython parser")
	}
	if _, err := p.exchange(make([]byte, maxFile+1)); err == nil {
		t.Fatal("accepted oversized source")
	}
	r := Report{graph: newCallIndex()}
	tooMany := []byte("import hashlib\n" + strings.Repeat("hashlib.sha1()\n", maxEntries+1))
	if err := r.pythonSource(p, "many.py", tooMany); err == nil || len(r.Uses) > 0 {
		t.Fatal("over-budget file returned partial results")
	}
	cancel()
	p.close()
	if err := r.pythonSource(p, "again.py", []byte("import hashlib")); err == nil {
		t.Fatal("closed parser accepted a request")
	}
	r = Report{graph: newCallIndex()}
	if err := r.pythonSource(&pythonParser{unavailable: true}, "app.py", []byte("import hashlib\nhashlib.md5(data)")); err == nil || len(r.Uses) != 1 || r.Uses[0].Evidence != "possible call by name" || !strings.Contains(strings.Join(r.Gaps, "\n"), "parser unavailable") {
		t.Fatal("missing parser must degrade to explicit hints", r, err)
	}
}
