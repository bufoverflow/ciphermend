package impact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestEncodedStorage(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "schema.sql", `CREATE TABLE proofs(
    payload_signature_hex VARCHAR(11),
    proofSignatureBase64 VARCHAR(8),
    signature_b64url VARCHAR(8),
    access_token VARBINARY(100),
    signature_metadata VARCHAR(1),
    token_count INTEGER,
    token_hash BINARY(32),
    tokenizer VARCHAR(1));`)
	writeFixture(t, root, "api.json", `{"properties":{
	"signature":{"type":"string","contentEncoding":"hex","maxLength":12},
	"signature_base64":{"type":"string","format":"byte","maxLength":8},
	"signatureHex":{"type":"string","contentEncoding":"base64","maxLength":8},
	"tokenExpiry":{"type":"string","maxLength":4},
	"tokenizer":{"type":"string","maxLength":5}}}`)
	s, err := Scan(root, nil)
	if err != nil || s.Coverage.Failed != 0 || len(s.Constraints) != 7 {
		t.Fatalf("unexpected storage hints %+v %v", s, err)
	}
	r := s.Assess(2, 4, 6)
	if !r.Blocked {
		t.Fatal("inferred encoding is not clearance")
	}
	for i, w := range []struct {
		enc                string
		required, separate int64
		result             string
	}{
		{"hex", 12, 12, "review"}, {"base64", 8, 12, "review"}, {"unknown", 0, 0, "unknown"},
		{"hex", 12, 12, "likely over limit"}, {"base64", 8, 12, "review"}, {"base64url", 8, 9, "review"}, {"", 6, 6, "review"},
	} {
		k := r.Checks[i]
		if k.Encoding != w.enc || k.Required != w.required || k.Separate != w.separate || k.Result != w.result || k.Reason == "" {
			t.Fatalf("bad check %d %+v", i, k)
		}
	}
	if !strings.Contains(r.Checks[1].Reason, "Separate") || !r.Checks[6].Token || r.Checks[0].Unit != "characters" || r.Checks[6].Unit != "bytes" {
		t.Fatal("missing serialization assumptions")
	}
	if k := r.Checks[0]; k.Before != 4 || k.Target != 8 || k.TargetDelta == nil || *k.TargetDelta != 4 {
		t.Error(k)
	}
	b, err := json.Marshal(r)
	if err != nil || !strings.Contains(string(b), `"separately_encoded":12`) || !strings.Contains(string(b), `"target_delta":4`) {
		t.Fatal("missing machine-readable transition")
	}
}

func TestWireBoundaries(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "data.proto", `message Proof {
 bytes signature = 16 [(validate.rules).bytes.max_len = 128];
 string signature_b64 = 15 [(buf.validate.field).string.max_bytes = 172];
 bytes token_hash = 2;
}`)
	s, err := Scan(root, nil)
	if err != nil || len(s.Constraints) != 2 {
		t.Fatal(s, err)
	}
	for _, v := range []struct {
		n, wire int64
		result  string
	}{
		{127, 130, "fits field"}, {128, 132, "fits field"}, {129, 133, "exceeds"},
	} {
		k := s.Assess(64, v.n, v.n).Checks[0]
		if k.WireBytes != v.wire || k.Result != v.result || k.Required != v.n {
			t.Fatal(k)
		}
	}
	k := s.Assess(64, 128, 128).Checks[1]
	if k.Required != 172 || k.WireBytes != 175 || k.Result != "review" {
		t.Fatal(k)
	}
	for _, n := range []int64{127, 128, 129} {
		r := ScanResult{Constraints: []Constraint{{Kind: sqlBinary, Limit: 128}}}.Assess(64, n, n)
		if r.Blocked != (n > 128) {
			t.Fatal("wrong SQL limit result", n)
		}
	}
}

func TestHeaderAndUnknownSerialization(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, root, "proxy.conf", "max_header_size=16\n")
	writeFixture(t, root, "api.yaml", "signature:\n  type: string\n  contentEncoding: custom\n  maxLength: 200\n")
	writeFixture(t, root, "proof.proto", `bytes signature = 1 [(custom).max_len = 50];
bytes other_signature = 2 [(validate.rules).string.max_len = 60];`)
	writeFixture(t, root, "db.sql", "signature BLOB(1048576)")
	s, err := Scan(root, nil)
	if err != nil || len(s.Constraints) != 5 {
		t.Fatal(s, err)
	}
	r := s.Assess(3, 6, 6)
	k := r.Checks[4]
	if k.Required != 8 || k.BearerFloor != 17 || !strings.Contains(k.Reason, "bearer") || !strings.Contains(r.Markdown(), "compact bearer ≥17 B") {
		t.Fatal(k)
	}
	if !r.Blocked || r.Checks[0].TargetDelta != nil || r.Checks[0].Required != 0 {
		t.Fatal("unsupported encoding was guessed")
	}
	for _, unknown := range r.Checks[1:4] {
		if unknown.Limit != 0 || unknown.Result != "review" {
			t.Fatal(unknown)
		}
	}
	writeFixture(t, root, "ambiguous.yaml", "signature:\n  maxLength: 8\n  maxLength: 1600\n")
	s, err = Scan(root, nil)
	if err != nil || s.Coverage.Failed != 1 {
		t.Fatal("duplicate keys treated as authoritative")
	}
}
