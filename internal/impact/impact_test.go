package impact

import (
	"encoding/base64"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixture(t *testing.T, root, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestStorageAndWire(t *testing.T) {
	root := t.TempDir()
	for name, text := range map[string]string{
		"db/schema.sql": "CREATE TABLE credentials (\n signature VARBINARY(7856),\n user_id CHAR(12),\n access_token VARCHAR(255));",
		"api.proto":     "message Proof {\n bytes signature = 16 [(buf.validate.field).bytes.max_len = 8192];\n string jwt = 17;\n}",
		"service.yaml":  "properties:\n  signature:\n    type: string\n    format: byte\n    maxLength: 4096\n  username:\n    maxLength: 25\nMTU: 1500\n",
		"api.json":      `{"in":"header","name":"Authorization","schema":{"type":"string","maxLength":512}}`,
		"nginx.conf":    "large_client_header_buffers 4 8k;\nclient_max_body_size 1m;",
		"server.go":     "MaxHeaderBytes: 8 << 10,\nreq.Header.Set(\"Authorization\", \"Bearer never-print-this\")",
		"service.ts":    "const token = jwt.sign(x);",
		"grpc.py":       "options = [('grpc.max_receive_message_length', 1024)]",
		"schema.prisma": "signature Bytes @db.VarBinary(512)",
	} {
		writeFixture(t, root, name, text)
	}
	s, err := Scan(root, nil)
	if err != nil || s.Coverage.Scanned != 9 || s.Coverage.Failed != 0 {
		t.Fatalf("%+v %v", s, err)
	}
	r := s.Assess(64, 7856, 7920)
	if !r.Blocked {
		t.Fatal("migration exceeding a binary field was not blocked")
	}
	type constraint struct {
		name  string
		line  int
		kind  string
		limit int64
	}
	want := map[constraint]int64{
		{"db/schema.sql", 2, sqlBinary, 7856}: 7920,
		{"db/schema.sql", 4, sqlText, 255}:    10560,
		{"api.proto", 2, protoRaw, 8192}:      7920,
		{"api.proto", 3, protoText, 0}:        10560,
		{"service.yaml", 5, apiBase64, 4096}:  10560,
		{"service.yaml", 8, mtu, 1500}:        7920,
		{"api.json", 1, apiText, 512}:         10560,
		{"nginx.conf", 1, header, 8192}:       10560,
		{"nginx.conf", 2, body, 1048576}:      7920,
		{"server.go", 1, header, 8192}:        10560,
		{"server.go", 2, header, 0}:           10560,
		{"service.ts", 1, header, 0}:          10560,
		{"grpc.py", 1, body, 1024}:            7920,
		{"schema.prisma", 1, sqlBinary, 512}:  7920,
	}
	for _, c := range r.Checks {
		key := constraint{c.Path, c.Line, c.Kind, c.Limit}
		if n, ok := want[key]; !ok || c.Required != n {
			t.Errorf("unexpected %+v", c)
		}
		delete(want, key)
	}
	if len(want) > 0 {
		t.Errorf("missing %v", want)
	}
	md := r.Markdown()
	for _, part := range []string{"## Compute & Storage Impact Diff", "Raw | 64 | 7856 | +7792 | 7920", "10561 B in unpadded Base64url or 10564 B in padded Base64", "7924 B on wire", "≥6 uncompressed packets", "db/schema.sql:2", "exceeds"} {
		if !strings.Contains(md, part) {
			t.Errorf("missing %q in %s", part, md)
		}
	}
	if strings.Contains(md, "never-print-this") {
		t.Fatal("published source text")
	}
	ordinary := s.Assess(0, 0, 0)
	if ordinary.Blocked || !strings.Contains(ordinary.Markdown(), "unknown") {
		t.Fatal("ordinary repairs need an explicit unknown size")
	}
}

func TestLimits(t *testing.T) {
	for _, n := range []int{1, 2, 3, 64, 7856, 49856} {
		s := sizes(int64(n))
		if s.Base64 != int64(base64.StdEncoding.EncodedLen(n)) || s.Base64URL != int64(base64.RawURLEncoding.EncodedLen(n)) || s.Hex != int64(2*n) {
			t.Fatalf("bad encoding math %+v", s)
		}
	}
	root := t.TempDir()
	writeFixture(t, root, "test.sql", "signature VARBINARY(7856)")
	s, err := Scan(root, nil)
	if err != nil || s.Assess(64, 7856, 7856).Blocked {
		t.Fatalf("exact binary field should fit %+v %v", s, err)
	}
	for _, v := range [][3]int64{{64, 7856, 7920}, {64, 7856, 0}, {0, 7856, 7856}, {64, 0, 64}, {64, 7856, 64}, {-1, 8, 10}, {64, 7856, math.MaxInt64}} {
		if !s.Assess(v[0], v[1], v[2]).Blocked {
			t.Fatalf("unsafe or unknown bounds accepted %v", v)
		}
	}
	if !(ScanResult{}).Assess(64, 128, 128).Blocked {
		t.Fatal("no evidence cannot establish a fit")
	}
}

func TestCoverageAndSafeMarkdown(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "secret.sql", "signature varbinary(44)")
	writeFixture(t, root, "src/node_modules/demo/private.sql", "signature varbinary(46)")
	writeFixture(t, root, "a\x60|<!-- ciphermend:end -->@mention\n.sql", "signature varchar(2)")
	writeFixture(t, root, "binary.sql", "signature varbinary(43)\x00")
	writeFixture(t, root, "broken.yaml", "signature: {maxLength: 4")
	writeFixture(t, root, "big.sql", strings.Repeat("x", maxFile+1))
	writeFixture(t, root, "notes.md", "signature varbinary(90)")
	if err := os.Symlink("secret.sql", filepath.Join(root, "shortcut.sql")); err != nil {
		t.Fatal(err)
	}
	s, err := Scan(root, func(name string) bool { return name != "secret.sql" })
	if err != nil || s.Coverage.Excluded != 3 || s.Coverage.Unsupported != 1 || s.Coverage.Failed != 3 || len(s.Constraints) != 1 {
		t.Fatalf("%+v %v", s, err)
	}
	r := s.Assess(64, 128, 128)
	md := r.Markdown()
	if !r.Blocked || strings.Contains(md, "<!--") || strings.Contains(md, "@mention") || strings.Contains(md, "secret.sql") || strings.Contains(md, "\n.sql") || !strings.Contains(md, "%60%7C") {
		t.Fatal(md)
	}
}

func TestBoundedReport(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "schema.sql", strings.Repeat("signature VARBINARY(65536),\n", maxHints+5))
	s, err := Scan(root, nil)
	if err != nil || !s.Coverage.Truncated || len(s.Constraints) != maxHints {
		t.Fatal("missing truncation signal")
	}
	r := s.Assess(64, 128, 128)
	if !r.Blocked || len(r.Markdown()) > 5000 || !strings.Contains(r.Markdown(), "additional constraints") {
		t.Fatal("incomplete scan should prevent automatic promotion")
	}
}

func TestDeclarationsAndUnresolvedInputs(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "table.sql", "-- signature VARBINARY(12)\n/* signature VARBINARY(13)\n */\nALTER TABLE records ALTER COLUMN signature\n TYPE VARBINARY(48000);\nSELECT 'signature VARBINARY(1)';\n")
	writeFixture(t, root, "sample.proto", "// bytes signature = 4;\nbytes signature = 3 [\n (validate.rules).bytes.max_len = 9000\n];\n")
	s, err := Scan(root, nil)
	if err != nil || len(s.Constraints) != 2 || s.Constraints[0].Line != 2 || s.Constraints[1].Line != 4 || s.Assess(64, 7856, 7920).Blocked {
		t.Fatalf("incorrect multi-line declarations %+v %v", s, err)
	}
	writeFixture(t, root, "openapi.json", `{"properties":{"signature":{"$ref":"#/unknown"}}}`)
	writeFixture(t, root, "service.yaml", "maxHeaderSize: '8192 + extra'\n")
	writeFixture(t, root, "server.proto", "bytes signature = 7 [(custom).max_len = foo];")
	s, err = Scan(root, nil)
	if err != nil || len(s.Constraints) != 5 || !s.Assess(64, 7856, 7920).Blocked {
		t.Fatalf("unresolved limits %+v %v", s, err)
	}
	for _, c := range s.Constraints {
		if c.Path != "sample.proto" && c.Path != "table.sql" && c.Limit != 0 {
			t.Fatalf("guessed unresolved width %+v", c)
		}
	}
}
