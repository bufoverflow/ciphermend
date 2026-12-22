// Package worker runs the same bounded validation contracts on hosted and
// Actions supervisors. The controller owns the image, job and acceptance plan.
package worker

import (
	"bytes"
	"errors"
	"math"
	"regexp"
	"slices"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/migration"
)

type Job struct {
	TagBench    bool                 `json:"tag_benchmark,omitempty"`
	DigestBench *DigestBenchmark     `json:"digest_benchmark,omitempty"`
	Signature   *migration.Signature `json:"signature,omitempty"`
	ID          string               `json:"job_id"`
	RepoID      int64                `json:"repository_id"`
	SourceSHA   string               `json:"source_sha"`
	Digest      string               `json:"digest"`
	Image       string               `json:"image"`
	Files       map[string][]byte    `json:"files"`
	Module      string               `json:"module,omitempty"`
	From        string               `json:"from,omitempty"`
	Version     string               `json:"version,omitempty"`
	Runtime     string               `json:"runtime,omitempty"`
	TypeScript  bool                 `json:"typescript,omitempty"`
	TestPath    string               `json:"test_path,omitempty"`
	Regression  string               `json:"regression,omitempty"`
	Limits      Limits               `json:"limits"`
}

type Limits struct {
	LatencyPct    *float64 `json:"latency_regression_pct,omitempty"`
	MemoryPct     *float64 `json:"peak_memory_regression_pct,omitempty"`
	ArtifactBytes *int64   `json:"artifact_growth_bytes,omitempty"`
}

const (
	Profile       = "go-linux-amd64-v1"
	JSProfile     = "js-linux-amd64-v1"
	PythonProfile = "python-linux-amd64-v1"
	repeats       = 3
)

func (j Job) Profile() string {
	if j.Runtime == "python" {
		return PythonProfile
	}
	if j.Runtime != "" {
		return JSProfile
	}
	return Profile
}

func (j Job) runtimes() []string {
	if j.Runtime == "python" {
		return []string{"python"}
	}
	return jsRuntimes(j.Runtime)
}

type Sample struct {
	LatencyNS     int64 `json:"latency_ns"`
	CPUMicrosec   int64 `json:"cpu_us"`
	PeakBytes     int64 `json:"peak_bytes"`
	ArtifactBytes int64 `json:"artifact_bytes"`
}
type Result struct {
	TagCosts    *TagCosts         `json:"tag_costs,omitempty"`
	DigestCosts *DigestCosts      `json:"digest_costs,omitempty"`
	Signature   *SignatureCosts   `json:"signature_costs,omitempty"`
	JobID       string            `json:"job_id"`
	Digest      string            `json:"digest"`
	SourceSHA   string            `json:"source_sha"`
	Passed      bool              `json:"passed"`
	Summary     string            `json:"summary"`
	Files       map[string][]byte `json:"files,omitempty"`
	Resolved    bool              `json:"resolved"`
	Profile     string            `json:"profile"`
	Runtime     string            `json:"runtime,omitempty"`
	Runtimes    []string          `json:"runtimes,omitempty"`
	Toolchain   string            `json:"toolchain,omitempty"`
	Compiler    string            `json:"compiler,omitempty"`
	Regression  string            `json:"regression,omitempty"`
	Baseline    []Sample          `json:"baseline,omitempty"`
	Candidate   []Sample          `json:"candidate,omitempty"`
}

var (
	jobIDPattern      = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)
	digestPattern     = regexp.MustCompile(`^(sha256:)?[a-f0-9]{64}$`)
	commitPattern     = regexp.MustCompile(`^[a-f0-9]{40}$`)
	imagePattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,254}@sha256:[a-f0-9]{64}$`)
	regressionPattern = regexp.MustCompile(`^Test[A-Z0-9_][A-Za-z0-9_]*$`)
	modulePattern     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._~/-]*$`)
	versionPattern    = regexp.MustCompile(`^v[0-9]+[.][0-9]+[.][0-9]+([-+][a-zA-Z0-9.+-]+)?$`)
	toolchainPattern  = regexp.MustCompile(`^go1[.][0-9]+[.][0-9]+$`)
	sumLine           = regexp.MustCompile(`^[a-zA-Z0-9._~/-]+ v[a-zA-Z0-9.+-]+(/go[.]mod)? h1:[A-Za-z0-9+/]{43}=$`)
	errContract       = errors.New("invalid validation contract")
	errMeasurement    = errors.New("missing or inconsistent build measurements")
)

func (j Job) valid() bool {
	if j.TagBench != (j.Regression == "TestCiphermendRawTag") || j.TagBench &&
		(j.Runtime != "" || j.Module != "" || j.Signature != nil || j.DigestBench != nil || len(j.Files) != 2) {
		return false
	}
	if j.DigestBench != nil && !j.validDigestJob() {
		return false
	}
	if j.Signature != nil && (!j.Signature.Valid() || j.Runtime != "node" || j.Module != "" || j.Regression != migration.TestName) {
		return false
	}
	if !jobIDPattern.MatchString(j.ID) || j.RepoID < 1 || !digestPattern.MatchString(j.Digest) ||
		!commitPattern.MatchString(j.SourceSHA) || !imagePattern.MatchString(j.Image) || len(j.Files) == 0 {
		return false
	}
	switch j.Runtime {
	case "python":
		return j.DigestBench != nil && !j.TypeScript && j.From == "" && j.Version == ""
	case "node", "browser", "both":
		return j.validJS()
	case "":
	default:
		return false
	}
	if j.TestPath != "" || j.TypeScript {
		return false
	}
	if j.Module != "" {
		if !modulePattern.MatchString(j.Module) || !versionPattern.MatchString(j.From) ||
			!versionPattern.MatchString(j.Version) || j.From == j.Version || j.Files["go.mod"] == nil || j.Regression != "" {
			return false
		}
	} else if j.From != "" || j.Version != "" || (j.Regression != "" && !regressionPattern.MatchString(j.Regression)) {
		return false
	}
	size, tests := 0, 0
	for name, data := range j.Files {
		size += len(data)
		if j.TagBench && !strings.HasSuffix(name, ".go") {
			return false
		}
		if !safeName(name) || len(data) == 0 || size > 1<<20 || (name != "go.mod" && name != "go.sum" && !strings.HasSuffix(name, ".go")) {
			return false
		}
		if strings.HasSuffix(name, "_test.go") {
			tests++
		}
	}
	return tests == 0 && j.Regression == "" || tests == 1 && j.Regression != ""
}

// CheckResult is the controller-side acceptance check. Publication must also
// recheck lease, policy, source and any evidence external to this test profile.
func CheckResult(j Job, r Result) error {
	if !j.valid() || !r.Passed || r.JobID != j.ID || r.Digest != j.Digest || r.SourceSHA != j.SourceSHA ||
		r.Profile != j.Profile() || r.Runtime != j.Runtime || !slices.Equal(r.Runtimes, j.runtimes()) ||
		r.Regression != j.Regression || r.Resolved != (j.Module != "") {
		return errContract
	}
	for name, data := range j.Files {
		if !bytes.Equal(data, r.Files[name]) {
			return errContract
		}
	}
	for name, data := range r.Files {
		if _, ok := j.Files[name]; !ok && (j.Runtime != "" || j.Module == "" || name != "go.sum" || !hasChecksum(data, j.Module, j.Version)) {
			return errContract
		}
	}
	if !r.TagCosts.matches(j.TagBench) || j.TagBench && r.TagCosts.Toolchain != r.Toolchain ||
		!r.Signature.matches(j.Signature, r.Toolchain) || !r.DigestCosts.matches(j.DigestBench, r.digestToolchain()) {
		return errMeasurement
	}
	if j.TypeScript != (r.Compiler != "") || j.TypeScript && !tsCompiler.MatchString(r.Compiler) {
		return errMeasurement
	}
	if j.Runtime == "python" {
		if !pythonToolchain.MatchString(r.Toolchain) {
			return errMeasurement
		}
	} else if j.Runtime != "" {
		if !validJSToolchain(j.Runtime, r.Toolchain) {
			return errMeasurement
		}
	} else if !toolchainPattern.MatchString(r.Toolchain) {
		return errMeasurement
	}
	return withinLimits(r.Baseline, r.Candidate, j.Limits)
}

func hasChecksum(data []byte, module, version string) bool {
	prefix := []byte(module + " " + version + " h1:")
	return validSum(data) && (bytes.HasPrefix(data, prefix) || bytes.Contains(data, append([]byte("\n"), prefix...)))
}

func validSum(data []byte) bool {
	if len(data) == 0 || len(data) > 1<<20 || data[len(data)-1] != '\n' {
		return false
	}
	for line := range bytes.Lines(data) {
		if !sumLine.Match(bytes.TrimSuffix(line, []byte("\n"))) {
			return false
		}
	}
	return true
}

func withinLimits(base, candidate []Sample, l Limits) error {
	for _, samples := range [][]Sample{base, candidate} {
		if len(samples) != repeats {
			return errMeasurement
		}
		for _, s := range samples {
			if s.LatencyNS <= 0 || s.CPUMicrosec <= 0 || s.PeakBytes <= 0 || s.ArtifactBytes <= 0 || s.ArtifactBytes != samples[0].ArtifactBytes {
				return errMeasurement
			}
		}
	}
	median := func(samples []Sample, metric func(Sample) int64) int64 {
		values := make([]int64, len(samples))
		for i, s := range samples {
			values[i] = metric(s)
		}
		slices.Sort(values)
		return values[len(values)/2]
	}
	over := func(limit *float64, metric func(Sample) int64) bool {
		if limit == nil {
			return false
		}
		b, c := median(base, metric), median(candidate, metric)
		return *limit < 0 || math.IsNaN(*limit) || math.IsInf(*limit, 0) || 100*float64(c-b)/float64(b) > *limit
	}
	if over(l.LatencyPct, func(s Sample) int64 { return s.LatencyNS }) {
		return errors.New("build latency limit exceeded")
	}
	if over(l.MemoryPct, func(s Sample) int64 { return s.PeakBytes }) {
		return errors.New("build peak memory limit exceeded")
	}
	if l.ArtifactBytes != nil && (*l.ArtifactBytes < 0 || candidate[0].ArtifactBytes-base[0].ArtifactBytes > *l.ArtifactBytes) {
		return errors.New("compiled package growth limit exceeded")
	}
	return nil
}
