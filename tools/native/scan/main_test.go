package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/registry"
)

func TestNativeScan(t *testing.T) {
	t.Setenv("CHECK_OSV", "false")
	t.Setenv("CHECK_REGISTRY", "true")
	t.Setenv("UPLOAD_ALERTS", "true")
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".github"), 0700); err != nil {
		t.Fatal(err)
	}
	put := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, path), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(config.Path, []byte("version: 1\nexecution: {backend: github-actions}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\n"))
	put("client.go", []byte("package client\nimport \"crypto/sha256\"\nfunc secretName(){sha256.Sum256([]byte(\"SENSITIVE\"))}"))
	key, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := registry.Payload{Generation: 1, Expires: time.Now().UTC().Add(time.Hour),
		Algorithms: []registry.Algorithm{{ID: "SHA-256", Family: "sha2", Classical: 2, Quantum: 2}},
		Advisories: []registry.Advisory{{ID: "TEST-ALERT", Algorithm: "SHA-256", State: "confirmed", Priority: "planned", Effect: "review", Source: "https://example.org/advisory"}},
	}
	raw, err := json.Marshal(registry.Envelope{Payload: p, Signature: ed25519.Sign(priv, p.SigningBytes())})
	if err != nil {
		t.Fatal(err)
	}
	put(".github/ciphermend-registry.json", raw)
	pub := base64.StdEncoding.EncodeToString(key)
	reg, err := registry.Verify(raw, pub, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("REGISTRY_KEY", pub)
	if _, _, err := collect(t.Context(), root); err == nil {
		t.Fatal("missing digest pin accepted")
	}
	t.Setenv("REGISTRY_DIGEST", reg.Digest)
	s, alerts, err := collect(t.Context(), root)
	if err != nil || s.Partial || s.Uses != 1 || s.Alerts != 1 || s.AlertsDigest == "" {
		t.Fatal(s, err)
	}
	summary, _ := json.Marshal(s)
	if bytes.Contains(summary, []byte("client.go")) || bytes.Contains(summary, []byte("TEST-ALERT")) {
		t.Fatal("dashboard included target or alert detail")
	}
	b, err := base64.StdEncoding.DecodeString(alerts)
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	sarif, err := io.ReadAll(z)
	if err != nil || !bytes.Contains(sarif, []byte("TEST-ALERT")) || strings.Contains(string(sarif), "SENSITIVE") || strings.Contains(string(sarif), "secretName") {
		t.Fatal("unsafe SARIF")
	}
	put("broken.go", []byte("package"))
	partial, alerts, err := collect(t.Context(), root)
	if err != nil || !partial.Partial || alerts != "" {
		t.Fatal("partial results could clear alerts", err)
	}
}

func TestNativeRejectsLinkedConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(root, ".github")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := collect(t.Context(), root); err != invalid {
		t.Fatal(err)
	}
}
