package worker

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goImage = "docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f"

func fixture() (snapshot, Job) {
	base := snapshot{
		"go.mod":  []byte("module example.org/library\n\ngo 1.25\n"),
		"size.go": []byte("package library\nfunc Size(s string) int { return len(s)+1 }\n"),
	}
	job := Job{
		ID: "demo", SourceSHA: strings.Repeat("1", 40), Digest: "sha256:" + strings.Repeat("2", 64),
		RepoID: 42, Image: goImage, Regression: "TestSize",
		Files: map[string][]byte{
			"size.go": []byte("package library\nfunc Size(s string) int { return len(s) }\n"),
			"size_test.go": []byte(`package library
import ("testing"; "os")
func TestSize(t *testing.T) {
  if Size("abc") != 3 || Size("") != 0 { t.Fatal("incorrect byte count") }
}
func TestIsolation(t *testing.T) {
  if os.Getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN") != "" || os.Geteuid() == 0 { t.Fatal() }
  if _,err:=os.Stat("/var/run/docker.sock"); !os.IsNotExist(err) {t.Fatal()}
}
`),
		},
	}
	return base, job
}

func TestDockerRegression(t *testing.T) {
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" {
		t.Skip("set CIPHERMEND_TEST_DOCKER=1 with the pinned Go image preloaded")
	}
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "must-not-reach-tests")
	dir := t.TempDir()
	src, j := fixture()
	for name, data := range src {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	result, err := Run(context.Background(), dir, j)
	if err != nil || CheckResult(j, result) != nil {
		t.Fatalf("run: %v, summary %s", err, result.Summary)
	}
	t.Logf("%s baseline %+v candidate %+v", result.Toolchain, result.Baseline, result.Candidate)
}

// Exercise Go's real module resolver against two seeded module versions.
// The fixture alone carries its test proxy in the tar to avoid a registry.
// Production always uses the file proxy baked into the approved image.
func TestDockerDependency(t *testing.T) {
	if os.Getenv("CIPHERMEND_TEST_DOCKER") != "1" {
		t.Skip("set CIPHERMEND_TEST_DOCKER=1 with the pinned Go image preloaded")
	}
	ctx := context.Background()
	src, j := fixture()
	delete(src, "size.go")
	src["go.mod"] = []byte("module example.org/library\n\ngo 1.25\n\nrequire example.org/unit v1.0.0\n")
	src["unit.go"] = []byte("package library\nimport \"example.org/unit\"\nvar A = unit.One\n")
	src["unit_test.go"] = []byte("package library\nimport \"testing\"\nfunc TestOne(t *testing.T) {if A != 1 {t.Fail()}}\n")
	j.Module, j.From, j.Version, j.Regression = "example.org/unit", "v1.0.0", "v1.0.1", ""
	j.Files = map[string][]byte{"go.mod": bytes.Replace(src["go.mod"], []byte(j.From), []byte(j.Version), 1)}
	for _, version := range []string{j.From, j.Version} {
		p := "_proxy/" + j.Module + "/@v/" + version
		src[p+".info"] = []byte(`{"Version":"` + version + `","Time":"2024-01-01T00:00:00Z"}`)
		src[p+".mod"] = []byte("module example.org/unit\n\ngo 1.23\n")
		var archive bytes.Buffer
		w := zip.NewWriter(&archive)
		for name, contents := range map[string][]byte{"go.mod": src[p+".mod"], "one.go": []byte("package unit\nconst One = 1 // " + version + "\n")} {
			f, e := w.Create(j.Module + "@" + version + "/" + name)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = f.Write(contents); e != nil {
				t.Fatal(e)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		src[p+".zip"] = archive.Bytes()
	}
	run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
		return docker(ctx, image, archive, "export GOPROXY=file:///tmp/src/_proxy\n"+script, args...)
	}
	archive, err := src.encode()
	if err != nil {
		t.Fatal(err)
	}
	sum, code, err := run(ctx, j.Image, archive, setup+"go mod download example.org/unit && cat go.sum")
	if err != nil || code != 0 || !validSum(sum) {
		t.Fatalf("fixture baseline resolution: %v exit %d", err, code)
	}
	src["go.sum"] = sum
	stale := j
	stale.From = "v0.9.0"
	if r, err := validate(ctx, src, stale, run); err == nil || r.Resolved || !strings.HasPrefix(r.Summary, "baseline module") {
		t.Fatalf("stale baseline: %v, summary %s", err, r.Summary)
	}
	result, err := validate(ctx, src, j, run)
	if err != nil || !result.Resolved || CheckResult(j, result) != nil || !bytes.Contains(result.Files["go.sum"], []byte(j.Module+" "+j.Version+" h1:")) {
		t.Fatalf("dependency validation: %v, summary %s", err, result.Summary)
	}
}
