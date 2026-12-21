package inventory

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestStableOccurrenceIDs(t *testing.T) {
	root := t.TempDir()
	source := `package example
import "crypto/sha256"
func first() {
  sha256.Sum256([]byte("SECRET-A"))
  sha256.Sum256([]byte("SECRET-B"))
}
func second() { sha256.Sum256(nil) }
`
	ids := func(code string) []string {
		t.Helper()
		write(t, root, "example.go", code)
		r := scan(t, root, Options{})
		if len(r.Uses) != 3 {
			t.Fatal(r.Uses)
		}
		var out []string
		pattern := regexp.MustCompile(`^CP-[A-Z2-7]{10}$`)
		for _, u := range r.Uses {
			if !pattern.MatchString(u.ID) || slices.Contains(out, u.ID) {
				t.Fatal("invalid or duplicate occurrence", u)
			}
			out = append(out, u.ID)
		}
		return out
	}
	orig := ids(source)
	moved := strings.ReplaceAll(source, "sha256.Sum256", "\n    sha256.Sum256")
	if got := ids(strings.ReplaceAll(moved, "SECRET", "REPLACED")); !slices.Equal(got, orig) {
		t.Fatal("position or secret argument changed occurrence IDs")
	}
	if got := ids(strings.Replace(source, "first", "renamed", 1)); got[0] == orig[0] || got[1] == orig[1] || got[2] != orig[2] {
		t.Fatal("identifier did not track enclosing function")
	}
	r := Report{Uses: []Use{{Path: "../outside"}}}
	if err := r.identify(); err == nil {
		t.Fatal("invalid path was assigned an ID")
	}
}

func TestCBOMLinks(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", manifest)
	write(t, root, "cache.go", `package cache
import "crypto/sha256"
func key() { sha256.Sum256([]byte("SECRET")) }`)
	r := scan(t, root, Options{Catalog: catalog})
	// Authenticated controller exports also have to work after persistence.
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var stored Report
	if err = json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	b, err := CBOM(stored)
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Components []struct {
			Ref        string `json:"bom-ref"`
			Properties []struct{ Name, Value string }
		}
	}
	if json.Unmarshal(b, &result) != nil || len(result.Components) != 2 || bytes.Contains(b, []byte("SECRET")) {
		t.Fatal("bad CBOM")
	}
	props := []map[string]string{{}, {}}
	for i, c := range result.Components {
		for _, p := range c.Properties {
			props[i][p.Name] = p.Value
		}
	}
	if props[0]["ciphermend:finding-id"] != r.Findings[0].ID || props[1]["ciphermend:finding-id"] != "" {
		t.Fatal("package finding must be attached to the library only", props)
	}
	if props[1]["ciphermend:occurrence-id"] != r.Uses[0].ID || result.Components[1].Ref != r.Uses[0].ID {
		t.Fatal("asset link mismatch", props)
	}
}

func TestCBOMOmitUnverifiedMaterial(t *testing.T) {
	root := t.TempDir()
	write(t, root, "key.pem", "-----BEGIN PRIVATE KEY-----\nSENSITIVE\n-----END PRIVATE KEY-----\n")
	write(t, root, "cert.crt", "-----BEGIN CERTIFICATE-----\nSENSITIVE\n-----END CERTIFICATE-----\n")
	r := scan(t, root, Options{})
	b, err := CBOM(r)
	if err != nil || len(r.Uses) != 2 || !bytes.Contains(b, []byte("2 key or certificate headers omitted")) ||
		bytes.Contains(b, []byte("SENSITIVE")) || bytes.Contains(b, []byte("cryptographic-asset")) {
		t.Fatal("misclassified or leaked material", err)
	}
}

func TestPublicSARIF(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go #1/go.mod", manifest)
	write(t, root, "private.go", "package foo\nimport \"crypto/sha256\"\nfunc secret(){ sha256.Sum256(nil) }")
	pkg, lock, _ := npmFixture("crypto-js", "4.1.1", false)
	write(t, root, "package.json", pkg)
	write(t, root, "package-lock.json", lock)
	r := scan(t, root, Options{Catalog: []byte("[" + advisory + "," + npmTestAdvisory + "]")})
	if len(r.Findings) != 2 {
		t.Fatal(r.Findings)
	}
	tampered := r.Findings[0]
	tampered.Path = "PRIVATE/go.mod"
	r.Findings = append(r.Findings, r.Findings[0], tampered, Finding{ID: "PRIVATE", Title: "PRIVATE", Substantiated: true})
	r.Gaps = append(r.Gaps, "PRIVATE")
	b, err := SARIF(r)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.ToLower(string(b)), "private") || bytes.Contains(b, []byte("secret")) {
		t.Fatal("SARIF included private data")
	}
	var doc struct {
		Version string
		Runs    []struct {
			Results []struct {
				RuleID              string
				PartialFingerprints map[string]string
				Locations           []struct {
					PhysicalLocation struct{ ArtifactLocation struct{ URI string } }
				}
			}
		}
	}
	if json.Unmarshal(b, &doc) != nil || doc.Version != "2.1.0" || len(doc.Runs) != 1 || len(doc.Runs[0].Results) != 2 {
		t.Fatalf("invalid or duplicate alerts: %s", b)
	}
	want := map[string]string{"osv-go-crypto": "go%20%231/go.mod", "osv-npm-crypto": "package-lock.json"}
	for _, result := range doc.Runs[0].Results {
		if len(result.Locations) != 1 || result.Locations[0].PhysicalLocation.ArtifactLocation.URI != want[result.RuleID] {
			t.Fatal("bad location", result)
		}
		id := result.PartialFingerprints["ciphermend/v1"]
		if !slices.ContainsFunc(r.Findings[:2], func(f Finding) bool { return f.ID == id && f.RuleID == result.RuleID }) {
			t.Fatal("fingerprint does not identify its finding", id)
		}
		delete(want, result.RuleID)
	}
	slices.Reverse(r.Findings)
	if again, err := SARIF(r); err != nil || !bytes.Equal(b, again) {
		t.Fatal("finding order changed SARIF", err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var replay Report
	if err = json.Unmarshal(raw, &replay); err != nil {
		t.Fatal(err)
	}
	if b, err := SARIF(replay); err != nil || !bytes.Contains(b, []byte(`"results":[]`)) {
		t.Fatal("persisted records authorized a public output")
	}
}
