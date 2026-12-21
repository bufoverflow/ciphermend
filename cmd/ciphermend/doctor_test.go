package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorOffline(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, ".github"), 0700); err != nil {
		t.Fatal(err)
	}
	sample, err := os.ReadFile("../../docs/examples/ciphermend-updates.yml")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	run := func() error { out.Reset(); return execute(t.Context(), []string{"doctor", "-root", dir}, &out) }
	if run() == nil {
		t.Fatal("missing configuration accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, ".github", "ciphermend.yml"), sample, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "example.go"), []byte("package canary"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil || !strings.Contains(out.String(), `"github_permissions":"unchecked"`) || strings.Contains(out.String(), "canary") {
		t.Fatal(err, out.String())
	}
	if err := os.WriteFile(filepath.Join(dir, "example.go"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	if run() == nil {
		t.Fatal("broken file accepted")
	}
}
