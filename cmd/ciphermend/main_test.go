package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/registry"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func TestExampleScan(t *testing.T) {
	const root = "../../examples/interop"
	for _, format := range []string{"json", "cbom"} {
		var out bytes.Buffer
		if err := execute(t.Context(), []string{"scan", "-root", root, "-config", "../../docs/examples/ciphermend.yml", "-recipes", "../../docs/examples/interop.json", "-format", format}, &out); err != nil {
			t.Fatal(err)
		}
		if !json.Valid(out.Bytes()) || strings.Contains(out.String(), "mac.Write(message)") {
			t.Fatal("unexpected output or source disclosure")
		}
		switch format {
		case "json":
			if !strings.Contains(out.String(), `"state": "planned"`) || !strings.Contains(out.String(), "core-library") {
				t.Fatal("missing plan")
			}
		case "cbom":
			if !strings.Contains(out.String(), "CycloneDX") {
				t.Fatal("missing CBOM")
			}
		}
	}
}

func TestRegistryFlags(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := base64.StdEncoding.EncodeToString(pub)
	p := registry.Payload{
		Generation: 1, Expires: time.Now().UTC().Add(time.Hour),
		Algorithms: []registry.Algorithm{{ID: "SHA-256", Classical: 2, Quantum: 2, Family: "sha2"}},
	}
	b, err := json.Marshal(registry.Envelope{Payload: p, Signature: ed25519.Sign(priv, p.SigningBytes())})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "registry.json")
	if err := os.WriteFile(file, b, 0600); err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Load(file, key, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	flags := []string{"-registry", file, "-registry-key", key}
	for _, pin := range [][]string{nil, {"-registry-digest", reg.Digest}} {
		var out bytes.Buffer
		args := append([]string{"scan", "-root", "../../examples/interop"}, flags...)
		if err := execute(t.Context(), append(args, pin...), &out); err != nil {
			t.Fatal(err)
		}
		var response struct{ Inventory inventory.Report }
		if err := json.Unmarshal(out.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		ref := response.Inventory.Registry
		if ref == nil || ref.Generation != p.Generation || !ref.Expires.Equal(p.Expires) || ref.Digest != reg.Digest || strings.Contains(out.String(), key) {
			t.Fatal("expected only verified registry metadata")
		}
	}
	for name, bad := range map[string][]string{
		"missing key":       {"-registry", file},
		"missing registry":  {"-registry-key", key},
		"empty environment": {"-registry=", "-registry-key="},
		"only pin":          {"-registry-digest", reg.Digest},
		"empty pin":         append(flags, "-registry-digest="),
		"wrong pin":         append(flags, "-registry-digest", strings.Repeat("0", 64)),
		"invalid key":       {"-registry", file, "-registry-key", "bad"},
		"wrong key":         {"-registry", file, "-registry-key", base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))},
	} {
		t.Run(name, func(t *testing.T) {
			for _, cmd := range []string{"scan", "validate"} {
				var out bytes.Buffer
				args := append([]string{cmd, "-root", "../../examples/interop"}, bad...)
				if err := execute(t.Context(), args, &out); err == nil || out.Len() != 0 {
					t.Fatalf("%s failed to stop before producing a report", cmd)
				}
			}
		})
	}
	t.Run("revoked during validation", func(t *testing.T) {
		var out bytes.Buffer
		args := append([]string{"-root", "../../examples/interop", "-recipes", "../../docs/examples/interop.json"}, flags...)
		revoke := func(_ context.Context, _ string, _ worker.Job) (worker.Result, error) {
			if err := os.WriteFile(file, []byte("{}"), 0600); err != nil {
				t.Fatal(err)
			}
			return worker.Result{}, nil
		}
		err := local(t.Context(), flag.NewFlagSet("validate", flag.ContinueOnError), args, &out, revoke)
		if err == nil || !strings.Contains(err.Error(), "registry changed") || out.Len() != 0 {
			t.Fatalf("expected a registry rejection before reporting results, got %v", err)
		}
	})
}

func TestLocalValidationAuthority(t *testing.T) {
	for _, tc := range []struct {
		name, fixture, recipes, state, release string
		passed                                 bool
	}{
		{"core checks passed", "interop", "interop", "needs-review", "held", true},
		{"core checks failed", "interop", "interop", "blocked", "held", false},
		{"integration checks passed", "javascript", "webcrypto", "validated", "prepared", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, _ string, j worker.Job) (worker.Result, error) {
				s := worker.Sample{LatencyNS: 100000, CPUMicrosec: 22, PeakBytes: 567, ArtifactBytes: 998}
				times := []worker.Sample{s, s, s}
				r := worker.Result{
					JobID: j.ID, SourceSHA: j.SourceSHA, Digest: j.Digest, Profile: j.Profile(),
					Toolchain: "go1.25.14", Files: j.Files, Regression: j.Regression, Passed: tc.passed,
					Baseline: times, Candidate: times, Runtime: j.Runtime,
				}
				if j.Runtime == "both" {
					r.Runtimes = []string{"node", "browser"}
					r.Toolchain = "node26.15.0+chromium160.0.8195.19"
				}
				return r, nil
			}
			args := []string{"-root", "../../examples/" + tc.fixture, "-recipes", "../../docs/examples/" + tc.recipes + ".json", "-js-image", standardImage}
			var out bytes.Buffer
			err := local(t.Context(), flag.NewFlagSet("validate", flag.ContinueOnError), args, &out, run)
			if (err == nil) != tc.passed {
				t.Fatalf("unexpected functional validation result %v", err)
			}
			var report struct{ Repairs []proposal }
			if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Repairs) != 1 {
				t.Fatal("expected one proposal", err)
			}
			p := report.Repairs[0]
			if p.State != tc.state || p.ReleasePlan.Status != tc.release || p.Result == nil || p.Result.Passed != tc.passed || p.Result.Files != nil {
				t.Fatalf("unexpected state %q, release %q, validation %+v", p.State, p.ReleasePlan.Status, p.Result)
			}
			if tc.state == "needs-review" && (!strings.Contains(p.Reason, "independent verification") || p.ReleasePlan.Reason != p.Reason || !strings.Contains(p.Release, p.Reason)) {
				t.Fatal("missing independent verification hold in the CLI result or release notes")
			}
		})
	}
}

func TestTypeScriptCLI(t *testing.T) {
	const root = "../../examples/typescript"
	for _, mode := range []string{"scan", "cbom", "validate"} {
		args := []string{mode, "-root", root, "-config", root + "/.github/ciphermend.yml", "-recipes", "../../docs/examples/typescript.json"}
		if mode == "cbom" {
			args[0] = "scan"
			args = append(args, "-format", "cbom")
		}
		var out bytes.Buffer
		err := execute(t.Context(), args, &out)
		if (err != nil) != (mode == "validate") || !json.Valid(out.Bytes()) || strings.Contains(out.String(), "bytes.buffer") {
			t.Fatal("unexpected TypeScript CLI result", err)
		}
		if mode == "cbom" {
			if !strings.Contains(out.String(), "badge.tsx:10:22") || !strings.Contains(out.String(), "SHA-256") {
				t.Fatal("missing TSX component location")
			}
			continue
		}
		var report struct{ Repairs []proposal }
		if err := json.Unmarshal(out.Bytes(), &report); err != nil || len(report.Repairs) != 1 {
			t.Fatal("expected one TSX proposal", err)
		}
		p := report.Repairs[0]
		if !p.TypeScript || p.Runtime != "both" || mode == "scan" && p.State != "planned" ||
			mode == "validate" && (p.State != "blocked" || p.Result == nil || !strings.Contains(p.Result.Summary, "-js-image")) {
			t.Fatalf("incorrect TypeScript plan %+v", p)
		}
	}
}

func TestInvalidInputs(t *testing.T) {
	for _, args := range [][]string{{}, {"unknown"}, {"scan", "-format", "bad"}, {"scan", "-osv", "-catalog", "a.json"}, {"serve"}, {"validate", "-format", "cbom"}, {"validate", "-root", t.TempDir()}, {"reconcile"}} {
		if err := execute(t.Context(), args, &bytes.Buffer{}); err == nil {
			t.Fatal(args)
		}
	}
}
func TestReconcile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pilot.db")
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger := model.Ledger{DB: db}
	now := time.Now()
	if _, ok, err := ledger.Begin(7, 200, 120, "pending", "hash", now); err != nil || !ok {
		t.Fatal("failed to reserve", err)
	}
	db.Close()
	args := []string{"reconcile", "-db", path, "-repo", "7", "-operation", "pending", "-nanos", "100"}
	for range 2 {
		if err := execute(t.Context(), args, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	db, err = openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ledger.DB = db
	period, err := ledger.Status(7, 200, now)
	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || info.Mode().Perm()&0077 != 0 || period.Spent != 100 || period.Remaining != 100 || period.Reserved != 0 {
		t.Fatal(period, err, statErr)
	}
}

func TestSignatureImpactPreview(t *testing.T) {
	const root = "../../examples/signatures"
	var out bytes.Buffer
	if err := execute(t.Context(), []string{"scan", "-root", root, "-config", root + "/.github/ciphermend.yml", "-recipes", "../../docs/examples/signatures.json", "-format", "impact"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"## Compute & Storage Impact Diff", "7920", "10560", "Migration needs review", "pending validation"} {
		if !strings.Contains(out.String(), marker) {
			t.Errorf("missing %q from impact preview", marker)
		}
	}
	if strings.Contains(out.String(), "verifyLegacyArtifact") || strings.Contains(out.String(), "Sign wall") {
		t.Fatal("preview included source or an unmeasured result")
	}
}

func TestSARIFScanOnly(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "example.pem"), []byte("-----BEGIN PRIVATE KEY-----\nsecret-canary\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	args := []string{"scan", "-root", dir, "-format", "sarif"}
	if err := execute(t.Context(), args, &out); err != nil || !json.Valid(out.Bytes()) || !strings.Contains(out.String(), `"version":"2.1.0"`) || strings.Contains(out.String(), "example.pem") || strings.Contains(out.String(), "secret-canary") {
		t.Fatal("invalid or unsafe report", err)
	}
	args[0] = "validate"
	out.Reset()
	if err := execute(t.Context(), args, &out); err == nil || out.Len() != 0 {
		t.Fatal("validation accepted scan-only output")
	}
}

func TestSourcePatchCLIRequiresController(t *testing.T) {
	for _, tc := range []struct{ fixture, goal, binding string }{
		{"generation", "source-goals", "makeDigest"},
		{"typescript", "ts-source-goals", "input.buffer"},
		{"interop", "go-source-goal", "hmac_alias"},
	} {
		root := "../../examples/" + tc.fixture
		for _, action := range []string{"scan", "validate"} {
			var out bytes.Buffer
			err := execute(t.Context(), []string{action, "-root", root,
				"-config", root + "/.github/ciphermend.yml", "-goals", "../../docs/examples/" + tc.goal + ".json"}, &out)
			if (err != nil) != (action == "validate") || !strings.Contains(out.String(), "Source generation requires the controller") ||
				strings.Contains(out.String(), tc.binding) || strings.Contains(out.String(), "files_digest") {
				t.Fatalf("offline %s %s claimed a source patch or exposed context: %v", tc.fixture, action, err)
			}
		}
	}
}
