package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"time"
)

// Run accepts a controller-provided checkout for the exact SourceSHA. Never
// execute any repository command on the supervisor, even if Docker is absent.
func Run(ctx context.Context, root string, job Job) (Result, error) {
	files, err := localSource(root)
	if err != nil {
		return failure(job, err), err
	}
	return validate(ctx, files, job, docker)
}

func failure(j Job, err error) Result {
	return Result{JobID: j.ID, Digest: j.Digest, SourceSHA: j.SourceSHA, Profile: Profile, Summary: err.Error()}
}

func validate(ctx context.Context, files snapshot, j Job, run executor) (Result, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	base, candidate, err := files.prepare(j)
	if err != nil {
		return failure(j, err), err
	}
	r := Result{JobID: j.ID, Digest: j.Digest, SourceSHA: j.SourceSHA, Profile: Profile, Files: maps.Clone(j.Files)}
	fail := func(err error) (Result, error) {
		r.Summary = err.Error()
		r.Files = nil
		r.Passed = false
		return r, err
	}
	before, err := base.encode()
	if err != nil {
		return fail(err)
	}
	if j.Module != "" {
		resolve := func(archive []byte, phase, want string) ([]byte, error) {
			out, code, err := run(ctx, j.Image, archive, resolveScript, j.Module)
			if err != nil {
				return nil, err
			}
			selected, sum, ok := bytes.Cut(out, []byte("\n"))
			if code != 0 || !ok || string(selected) != j.Module+" "+want || !hasChecksum(sum, j.Module, want) {
				return nil, fmt.Errorf("%s module resolution or offline checksum verification failed", phase)
			}
			return sum, nil
		}
		// The advisory must apply to the version actually selected by Go.
		// Never carry sums generated for the baseline into the candidate.
		if _, err := resolve(before, "baseline", j.From); err != nil {
			return fail(err)
		}
		src, err := candidate.encode()
		if err != nil {
			return fail(err)
		}
		sum, err := resolve(src, "candidate", j.Version)
		if err != nil {
			return fail(err)
		}
		r.Resolved = true
		if !bytes.Equal(files["go.sum"], sum) {
			r.Files["go.sum"] = sum
			candidate["go.sum"] = sum
		}
	}
	after, err := candidate.encode()
	if err != nil {
		return fail(err)
	}
	baselinePackage := ""
	for _, input := range []struct {
		name    string
		archive []byte
	}{{"baseline", before}, {"candidate", after}} {
		out, code, err := run(ctx, j.Image, input.archive, testScript)
		if err != nil {
			return fail(err)
		}
		pkg, ok := suite(out, code, j.Regression, input.name == "baseline" && j.Regression != "")
		if !ok || (input.name == "candidate" && baselinePackage != pkg) {
			return fail(fmt.Errorf("%s test expectations unmet", input.name))
		}
		baselinePackage = pkg
	}
	r.Regression = j.Regression
	for range repeats {
		for _, trial := range []struct {
			source  []byte
			samples *[]Sample
		}{{before, &r.Baseline}, {after, &r.Candidate}} {
			out, code, err := run(ctx, j.Image, trial.source, measureScript)
			if err != nil {
				return fail(err)
			}
			var sample Sample
			var goVersion string
			_, err = fmt.Sscan(string(out), &goVersion, &sample.LatencyNS, &sample.CPUMicrosec, &sample.PeakBytes, &sample.ArtifactBytes)
			if err != nil || code != 0 || (r.Toolchain != "" && goVersion != r.Toolchain) {
				return fail(errMeasurement)
			}
			r.Toolchain = goVersion
			*trial.samples = append(*trial.samples, sample)
		}
	}
	r.Passed = true
	if err := CheckResult(j, r); err != nil {
		return fail(err)
	}
	r.Summary = "Go tests and cold build measurements passed on Linux/amd64 with cgo disabled"
	return r, nil
}

// Consume the test tool's structured events, never relay raw repository output.
// A missing, skipped, or noncompiling regression is not a negative test result.
func suite(out []byte, exit int, regression string, expectFailure bool) (string, bool) {
	decoder := json.NewDecoder(bytes.NewReader(out))
	expected := "pass"
	if expectFailure {
		expected = "fail"
	}
	var pkg, failedPackage string
	passed, matched := 0, 0
	for {
		var e struct{ Action, Package, Test string }
		if err := decoder.Decode(&e); err == io.EOF {
			break
		} else if err != nil || e.Action == "build-fail" {
			return "", false
		}
		if e.Action == "fail" {
			if !expectFailure {
				return "", false
			}
			if e.Test == "" && failedPackage == "" {
				failedPackage = e.Package
			} else if e.Test != regression {
				return "", false
			}
		}
		if e.Test != "" && e.Action == "pass" {
			passed++
		}
		if regression != "" && e.Test == regression {
			switch e.Action {
			case "run":
				if pkg != "" || e.Package == "" {
					return "", false
				}
				pkg = e.Package
			case "skip", "pass", "fail":
				if pkg != e.Package || e.Action != expected {
					return "", false
				}
				matched++
			}
		}
	}
	if regression != "" && (matched != 1 || pkg == "") {
		return "", false
	}
	if expectFailure {
		return pkg, exit == 1 && pkg == failedPackage
	}
	return pkg, exit == 0 && passed > 0
}
