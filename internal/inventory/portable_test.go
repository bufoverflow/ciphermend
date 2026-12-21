package inventory

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestPortableSuffixCorpus(t *testing.T) {
	// Every new suffix must have a positive example and a near miss.
	examples := []struct{ extensions, positive, negative, want string }{
		{".java .kt .kts .scala .sc .groovy .gvy .gradle", `MessageDigest.getInstance("SHA-256")`, `// MessageDigest.getInstance("SHA-1")`, "SHA-256"},
		{".cs .csx .fs .fsx", "SHA256.HashData(data)", "/* MD5.Create() */", "SHA-256"},
		{".rs", "Sha256::digest(data)", `"Sha256::digest(data)"`, "SHA-256"},
		{".swift", "SHA256.hash(data: data)", "otherSHA256.hash(data: data)", "SHA-256"},
		{".m .mm", "CC_SHA256(bytes, len, out)", "/* CC_MD5(a,b,c) */", "SHA-256"},
		{".cxx .hh .hxx .ipp .inl .cu .cuh", "EVP_sha256()", `"EVP_sha256()"`, "SHA-256"},
		{".rb .rake .gemspec .ru", "Digest::SHA256.hexdigest(data)", "# Digest::SHA256.digest()", "SHA-256"},
		{".php .php8 .phtml", "hash_hmac('sha256', $data, $key)", "# md5($value)", "HMAC-SHA-256"},
		{".pl .pm", "sha256_hex($data)", "# sha256_hex($data)", "SHA-256"},
		{".dart", "sha256.convert(data)", "prefix_sha256.convert(data)", "SHA-256"},
		{".sql .psql", "SELECT MD5(col)", "-- select SHA1(col)", "MD5"},
		{".sh .bash .zsh .ksh .fish", "sha256sum archive", "echo sha256sum", "SHA-256"},
		{".json .jsonc .yaml .yml .toml .ini .conf .cfg .properties .tf .tfvars .hcl .cnf .env", `{"algorithm":"SHA-256"}`, `{"password":"SHA-256"}`, "SHA-256"},
		{".pem .key .pub .crt .cer .csr .p8 .pkcs8", "-----BEGIN PRIVATE KEY-----", "comment -----BEGIN PRIVATE KEY-----", ""},
	}
	seen := make(map[string]bool)
	for _, ex := range examples {
		for _, ext := range strings.Fields(ex.extensions) {
			if seen[ext] || !portableSuffix(ext) {
				t.Fatal(ext)
			}
			seen[ext] = true
			t.Run(ext, func(t *testing.T) {
				for _, sample := range []string{ex.negative, ex.positive} {
					var r Report
					data := []byte("\n" + sample + "\n")
					if err := r.portableSource("sample"+ext, ext, data); err != nil || string(data) != "\n"+sample+"\n" {
						t.Fatalf("parse modified input or failed %v", err)
					}
					if sample == ex.negative {
						if len(r.Uses) > 0 {
							t.Fatalf("false positive %+v", r.Uses)
						}
						continue
					}
					if len(r.Uses) != 1 || len(r.Findings) != 0 || len(r.Gaps) == 0 {
						t.Fatalf("unexpected inventory %+v", r)
					}
					u := r.Uses[0]
					if u.Algorithm != ex.want || u.Line != 2 || u.Column <= 0 || u.Language == "" || !strings.HasPrefix(u.Evidence, "lexical") {
						t.Fatal(u)
					}
				}
			})
		}
	}
	if len(seen) != len(portable) || len(seen) < 45 {
		t.Fatal("expected tests for every portable suffix")
	}
}

func TestPortableInventoryConfidentiality(t *testing.T) {
	root := t.TempDir()
	const private = "DO-NOT-EXPORT-987654"
	write(t, root, "service.java", `MessageDigest.getInstance("`+private+`"); Mac.getInstance("HmacSHA256");`)
	write(t, root, "private.pem", "-----BEGIN RSA PRIVATE KEY-----\r\n"+private+"\n-----END RSA PRIVATE KEY-----")
	write(t, root, "server.pub", "ssh-ed25519 "+private+" secret@example.invalid\n")
	write(t, root, "hash.php", "password_hash('"+private+"', 1)")
	write(t, root, "settings.yaml", "algorithm: "+private+"\ntls_min_version: TLSv1.2\n")
	write(t, root, "ignored.md", "-----BEGIN PRIVATE KEY-----")
	write(t, root, "ignored.txt", "-----BEGIN PRIVATE KEY-----")
	r := scan(t, root, Options{})
	if len(r.Uses) != 6 || len(r.Findings) != 0 || r.Coverage.Completed != 5 || r.Coverage.Unsupported != 2 {
		t.Fatalf("unexpected inventory totals %d %+v", len(r.Uses), r.Coverage)
	}
	want := []string{"", "", "", "", "HMAC-SHA-256", "TLS-1.2"}
	for i, u := range r.Uses {
		if u.Algorithm != want[i] {
			t.Fatalf("wrong classification at %d", i)
		}
	}
	if r.Uses[1].Provider != "PEM" || r.Uses[2].Provider != "OpenSSH" || r.Uses[5].Purpose != "transport security" {
		t.Fatal("material or transport labels missing")
	}
	for _, render := range []func(Report) ([]byte, error){func(r Report) ([]byte, error) { return json.Marshal(r) }, CBOM} {
		raw, err := render(r)
		if err != nil || bytes.Contains(raw, []byte(private)) || bytes.Contains(raw, []byte("secret@example.invalid")) {
			t.Fatal("export failed or exposed a literal")
		}
	}
}

func TestPortableBoundaries(t *testing.T) {
	for _, tc := range []struct {
		ext  string
		data []byte
	}{
		{".java", []byte{255}}, {".json", []byte("{")}, {".key", []byte("x\x00y")},
		{".rs", bytes.Repeat([]byte(" "), maxFile+1)}, {".txt", []byte("md5()")},
	} {
		var r Report
		if err := r.portableSource("test"+tc.ext, tc.ext, tc.data); err == nil || len(r.Uses) != 0 {
			t.Fatal("unreadable input accepted")
		}
	}
	r := Report{Uses: make([]Use, maxEntries-1)}
	for range 2 {
		if err := r.portableSource("a.rs", ".rs", []byte("Sha1::new(); Sha256::new()")); err != nil || len(r.Uses) != maxEntries {
			t.Fatal("observation bound not enforced")
		}
	}
}
