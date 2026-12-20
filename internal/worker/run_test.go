package worker

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func events(action, name string) []byte {
	return []byte(fmt.Sprintf(`{"Action":"run","Package":"example.org/library","Test":"%s"}
{"Action":"%s","Package":"example.org/library","Test":"%s"}
{"Action":"%s","Package":"example.org/library"}`, name, action, name, action))
}

func simulated(ctx context.Context, image string, src []byte, script string, args ...string) ([]byte, int, error) {
	switch script {
	case testScript:
		if !bytes.Contains(src, []byte("func TestSize")) {
			return nil, 1, nil
		}
		if bytes.Contains(src, []byte("len(s)+1")) {
			return events("fail", "TestSize"), 1, nil
		}
		return events("pass", "TestSize"), 0, nil
	case measureScript:
		return []byte("go1.25.14 15000 200 4000 5000\n"), 0, nil
	}
	return nil, -1, errBackend
}

func TestRegressionEvidence(t *testing.T) {
	for _, tt := range []struct {
		out          []byte
		code         int
		baseline, ok bool
	}{
		{events("pass", "TestSize"), 0, false, true},
		{events("fail", "TestSize"), 1, true, true},
		{events("fail", "TestSize"), 0, true, false},
		{events("fail", "TestOther"), 1, true, false},
		{events("skip", "TestSize"), 0, false, false},
		{events("pass", "TestOther"), 0, false, false},
		{events("pass", "TestSize"), 0, true, false},
		{[]byte(`{"Action":"build-fail"}`), 1, true, false},
		{nil, 1, true, false},
		{[]byte("broken build"), 1, true, false},
		{append(events("fail", "TestOther"), events("fail", "TestSize")...), 1, true, false},
	} {
		if _, ok := suite(tt.out, tt.code, "TestSize", tt.baseline); ok != tt.ok {
			t.Errorf("unexpected suite verdict for %s", tt.out)
		}
	}
	src, j := fixture()
	out, err := validate(context.Background(), src, j, simulated)
	if err != nil || CheckResult(j, out) != nil {
		t.Fatalf("valid result rejected: %v", err)
	}
	for _, mutate := range []func(*Result){
		func(r *Result) { r.JobID = "other" },
		func(r *Result) { r.Digest = "stale" },
		func(r *Result) { r.SourceSHA = "stale" },
		func(r *Result) { r.Profile = "other" },
		func(r *Result) { r.Regression = "" },
		func(r *Result) { r.Passed = false },
		func(r *Result) { r.Resolved = true },
		func(r *Result) { r.Baseline = nil },
		func(r *Result) { r.Candidate[0].ArtifactBytes++ },
		func(r *Result) { r.Files["go.sum"] = []byte("unexpected") },
		func(r *Result) { r.Files["../size.go"] = []byte("unexpected") },
		func(r *Result) { r.Files["size.go"] = []byte("other") },
		func(r *Result) { delete(r.Files, "size_test.go") },
	} {
		r := out
		r.Candidate = slices.Clone(out.Candidate)
		r.Files = maps.Clone(out.Files)
		mutate(&r)
		if CheckResult(j, r) == nil {
			t.Error("accepted a tampered result")
		}
	}
	src["size_test.go"] = []byte("must not overwrite")
	if _, err := validate(context.Background(), src, j, simulated); err == nil {
		t.Error("accepted replacement test")
	}
}

func TestLimits(t *testing.T) {
	rate := 5.0
	growth := int64(4)
	l := Limits{LatencyPct: &rate, MemoryPct: &rate, ArtifactBytes: &growth}
	set := func(n int64) []Sample { s := Sample{n, 1, n, n}; return []Sample{s, s, s} }
	if withinLimits(set(100), set(104), l) != nil || withinLimits(set(100), set(105), l) == nil {
		t.Error("wrong absolute limit")
	}
	l.ArtifactBytes = nil
	if withinLimits(set(100), set(105), l) != nil || withinLimits(set(100), set(106), l) == nil {
		t.Error("wrong relative limit")
	}
	l.LatencyPct = nil
	if withinLimits(set(100), set(106), l) == nil {
		t.Error("peak memory limit ignored")
	}
	if withinLimits(set(0), set(1), Limits{}) == nil || withinLimits(nil, nil, Limits{}) == nil {
		t.Error("accepted incomplete measurements")
	}
	if withinLimits(set(1), set(100), Limits{}) != nil {
		t.Error("imposed unconfigured threshold")
	}
}

func TestDockerContract(t *testing.T) {
	args := dockerArgs("container", goImage, testScript)
	for _, required := range []string{"--pull=never", "--network=none", "--cap-drop=ALL", "--read-only", "--user=65534:65534", "--security-opt=no-new-privileges", "--memory=2g", "--cpus=2", "--pids-limit=256", "--env=GOWORK=off", "--env=GOTOOLCHAIN=local", "--env=GOPROXY=file:///opt/proxy"} {
		if !slices.Contains(args, required) {
			t.Errorf("missing %s", required)
		}
	}
	for _, arg := range args {
		if strings.Contains(arg, "docker.sock") || strings.Contains(arg, "--mount") || strings.Contains(arg, "--volume") || strings.Contains(arg, "TOKEN") {
			t.Error("host exposure")
		}
	}
	src, j := fixture()
	j.Image = "golang:latest"
	if _, err := validate(context.Background(), src, j, simulated); !errors.Is(err, errContract) {
		t.Error("allowed unpinned image")
	}
	dir := t.TempDir()
	if err := os.Symlink("../outside", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := localSource(dir); !errors.Is(err, errSource) {
		t.Error("accepted local symlink")
	}
}

func TestDockerClientSocket(t *testing.T) {
	t.Setenv("DOCKER_HOST", "tcp://do-not-inherit:2375")
	t.Setenv("CIPHERMEND_DOCKER_HOST", "")
	env, err := dockerClientEnv("/tmp/local-profile")
	if err != nil || strings.Contains(strings.Join(env, "\n"), "DOCKER_HOST=") {
		t.Fatal("unexpected ambient socket")
	}
	const host = "unix:///tmp/local-docker/docker.sock"
	t.Setenv("CIPHERMEND_DOCKER_HOST", host)
	env, err = dockerClientEnv("/tmp/local-profile")
	if err != nil || !slices.Contains(env, "DOCKER_HOST="+host) {
		t.Fatal("local socket missing")
	}
	if strings.Contains(strings.Join(dockerArgs("sandbox", goImage, testScript), " "), "DOCKER_HOST") {
		t.Fatal("socket exposed to container")
	}
	for _, bad := range []string{"tcp://example.org:2375", "ssh://example.org", "unix://server/path", "unix:///", "unix:////host/path", "unix:///tmp/../x", "unix:///tmp/x?query", "unix:///tmp/%2F", "unix:///tmp/x#y"} {
		t.Setenv("CIPHERMEND_DOCKER_HOST", bad)
		if _, err := dockerClientEnv("cfg"); !errors.Is(err, errBackend) {
			t.Errorf("accepted %s", bad)
		}
	}
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if _, err := z.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestArchiveSource(t *testing.T) {
	for _, h := range []tar.Header{
		{Name: "../escape"}, {Name: "/absolute"}, {Name: "foo\\bar"}, {Name: ".git/HEAD"},
		{Name: "link", Typeflag: tar.TypeSymlink, Linkname: "/token"},
		{Name: "hard", Typeflag: tar.TypeLink, Linkname: "/token"},
		{Name: "special", Typeflag: tar.TypeFifo},
	} {
		var b bytes.Buffer
		w := tar.NewWriter(&b)
		if err := w.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := archiveSource(bytes.NewReader(gzipBytes(t, b.Bytes()))); err == nil {
			t.Errorf("accepted %s", h.Name)
		}
	}
	src, _ := fixture()
	b, err := src.encode()
	if err != nil {
		t.Fatal(err)
	}
	compressed := gzipBytes(t, b)
	compressed[len(compressed)-1] ^= 1
	if _, err := archiveSource(bytes.NewReader(compressed)); err == nil {
		t.Error("corrupt trailer")
	}
}

func TestModuleResolution(t *testing.T) {
	src, j := fixture()
	j.Module, j.From, j.Version, j.Regression = "example.org/unit", "v1.2.2", "v1.2.3", ""
	src["go.mod"] = []byte("module example.org/library\nrequire example.org/unit v1.2.2\n")
	j.Files = map[string][]byte{"go.mod": []byte("module example.org/library\nrequire example.org/unit v1.2.3\n")}
	for _, invalid := range []string{"", "latest", j.Version} {
		wrong := j
		wrong.From = invalid
		if wrong.valid() {
			t.Fatalf("accepted invalid baseline %q", invalid)
		}
	}
	sum := func(version string) string {
		return j.Module + " " + version + " h1:" + strings.Repeat("A", 43) + "=\n"
	}
	for _, tc := range []struct {
		baseline, candidate string
	}{
		{j.From, j.Version},
		{"v1.2.1", j.Version},
		{"", j.Version},
		{j.From, j.From},
		{j.From, ""},
	} {
		resolutions := 0
		run := func(ctx context.Context, image string, archive []byte, script string, args ...string) ([]byte, int, error) {
			switch script {
			case resolveScript:
				if len(args) != 1 || args[0] != j.Module {
					t.Fatal("missing resolver module")
				}
				version, manifest := tc.baseline, src["go.mod"]
				if resolutions == 1 {
					version, manifest = tc.candidate, j.Files["go.mod"]
				}
				resolutions++
				if !bytes.Contains(archive, manifest) {
					t.Fatal("resolver got the wrong input graph")
				}
				return []byte(j.Module + " " + version + "\n" + sum(version)), 0, nil
			case testScript:
				return events("pass", "TestLibrary"), 0, nil
			}
			return simulated(ctx, image, archive, script, args...)
		}
		result, err := validate(context.Background(), src, j, run)
		matched := tc.baseline == j.From && tc.candidate == j.Version
		if (err == nil) != matched || result.Resolved != matched {
			t.Fatalf("module resolution %+v: %v", tc, err)
		}
		if tc.baseline != j.From && resolutions != 1 || tc.baseline == j.From && resolutions != 2 {
			t.Fatalf("unexpected resolution count %d for %+v", resolutions, tc)
		}
		if matched && string(result.Files["go.sum"]) != sum(j.Version) {
			t.Error("checksum update missing")
		}
	}
}

func TestContractEncoding(t *testing.T) {
	_, j := fixture()
	data, _ := json.Marshal(j)
	if bytes.Contains(data, []byte(`"from"`)) {
		t.Fatal("recipe got a module baseline")
	}
	j.From = "v1.0.0"
	data, _ = json.Marshal(j)
	if !bytes.Contains(data, []byte(`"from":"v1.0.0"`)) {
		t.Fatal("module baseline not serialized")
	}
	for _, key := range []string{`"job_id"`, `"source_sha"`, `"repository_id"`} {
		if !bytes.Contains(data, []byte(key)) {
			t.Errorf("missing %s", key)
		}
	}
}
