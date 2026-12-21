package inventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/registry"
)

func signedExportReport(t *testing.T) (Report, Decision) {
	t.Helper()
	root := t.TempDir()
	write(t, root, "test #1.go", `package sample
import "crypto/sha256"
func digest() { sha256.Sum256([]byte("SENSITIVE-ARG")) }
`)
	write(t, root, "opaque.key", "-----BEGIN PRIVATE KEY-----\nSENSITIVE-KEY\n-----END PRIVATE KEY-----\n")
	write(t, root, "go.mod", manifest)
	r := scan(t, root, Options{Catalog: catalog})
	now := time.Now().UTC()
	p := registry.Payload{
		Generation: 1, Expires: now.Add(time.Hour),
		Algorithms: []registry.Algorithm{{ID: "SHA-256", Family: "sha2", Classical: 2, Quantum: 2}},
	}
	for _, state := range []string{"confirmed", "reported", "withdrawn"} {
		p.Advisories = append(p.Advisories, registry.Advisory{
			ID: "TEST-" + state, Algorithm: "SHA-256", State: state, Priority: "planned",
			Source: "https://example.org/SENSITIVE-URL", Effect: "review",
		})
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(registry.Envelope{Payload: p, Signature: ed25519.Sign(priv, p.SigningBytes())})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Verify(data, base64.StdEncoding.EncodeToString(pub), now)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.ApplyRegistry(reg, now, 0); err != nil {
		t.Fatal(err)
	}
	for _, d := range r.Decisions {
		if d.State == "confirmed" && d.Verified() {
			return r, d
		}
	}
	t.Fatal("missing confirmed policy decision")
	return Report{}, Decision{}
}

func TestConfirmedPolicyExports(t *testing.T) {
	r, confirmed := signedExportReport(t)
	for _, test := range []struct {
		name   string
		export func(Report) ([]byte, error)
	}{
		{"sarif", SARIF}, {"cbom", CBOM},
	} {
		t.Run(test.name, func(t *testing.T) {
			data, err := test.export(r)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Count(data, []byte(confirmed.ID)) != 1 || !bytes.Contains(data, []byte(r.Findings[0].ID)) {
				t.Fatal("missing policy or package advisory")
			}
			for _, unwanted := range []string{"SENSITIVE", "TEST-reported", "TEST-withdrawn", "PRIVATE KEY"} {
				if bytes.Contains(data, []byte(unwanted)) {
					t.Fatalf("export included %s", unwanted)
				}
			}
			if test.name == "sarif" {
				for _, want := range []string{"TEST-confirmed", "test%20%231.go", `"startLine":3`, `"ciphermend/v1":"` + confirmed.ID + `"`} {
					if !bytes.Contains(data, []byte(want)) {
						t.Errorf("missing SARIF evidence %s", want)
					}
				}
			} else if !bytes.Contains(data, []byte(confirmed.Occurrence)) {
				t.Fatal("missing CBOM occurrence link")
			}
			duplicate := r
			duplicate.Decisions = append(slices.Clone(r.Decisions), confirmed)
			slices.Reverse(duplicate.Decisions)
			if again, err := test.export(duplicate); err != nil || !bytes.Equal(data, again) {
				t.Fatal("duplicate or reordered decisions changed output", err)
			}
		})
	}
}

func TestUnverifiedPolicyExports(t *testing.T) {
	r, confirmed := signedExportReport(t)
	for _, scenario := range []string{"forged", "registry", "expired", "occurrence", "replay"} {
		t.Run(scenario, func(t *testing.T) {
			other := r
			ref := *r.Registry
			other.Registry = &ref
			other.Decisions = []Decision{confirmed}
			switch scenario {
			case "forged":
				other.Decisions[0].Source = "https://example.org/forged"
			case "registry":
				ref.Digest = strings.Repeat("a", 64)
			case "expired":
				ref.Expires = time.Now().Add(-time.Minute)
			case "occurrence":
				other.Uses = nil
			case "replay":
				data, err := json.Marshal(r)
				if err != nil {
					t.Fatal(err)
				}
				other = Report{}
				if err := json.Unmarshal(data, &other); err != nil {
					t.Fatal(err)
				}
			}
			for _, export := range []func(Report) ([]byte, error){SARIF, CBOM} {
				if data, err := export(other); err != nil || bytes.Contains(data, []byte(confirmed.ID)) {
					t.Fatal("incorrect export of policy decision", err)
				}
			}
		})
	}
}
