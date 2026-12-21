package worker

import (
	"errors"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/migration"
)

func signatureFixture() (Job, Result) {
	src, j := jsFixture()
	j.Signature = &migration.Signature{From: "ES256", To: "SLH-DSA-SHA2-128s", MaxDualVerifyUS: 10, MaxDualSignUS: 10}
	j.Runtime, j.Regression = "node", migration.TestName
	j.Files["digest.mjs"], j.Files[j.TestPath] = j.Signature.Generate(src["digest.mjs"], "digest.mjs")
	samples := func() []OperationCost {
		return []OperationCost{{NS: 100000, CPU: 95}, {NS: 10000, CPU: 10}, {NS: 9000, CPU: 8}}
	}
	run := Sample{LatencyNS: 100, CPUMicrosec: 1, PeakBytes: 10, ArtifactBytes: 20}
	r := Result{JobID: j.ID, Digest: j.Digest, SourceSHA: j.SourceSHA, Profile: j.Profile(), Runtime: j.Runtime,
		Runtimes: []string{"node"}, Toolchain: "node26.15.0", Passed: true, Files: j.Files, Regression: j.Regression,
		Baseline: []Sample{run, run, run}, Candidate: []Sample{run, run, run}}
	r.Signature = &SignatureCosts{Target: j.Signature.To, Toolchain: r.Toolchain, BeforeBytes: 64, AfterBytes: 7856, BeforePublicDER: 91, AfterPublicDER: 50,
		BeforeSign: samples(), BeforeVerify: samples(), AfterSign: samples(), AfterVerify: samples(), DualSign: samples(), DualVerify: samples()}
	return j, r
}

func TestSignatureMeasurements(t *testing.T) {
	j, r := signatureFixture()
	if text := r.Signature.Markdown(); !strings.Contains(text, "141 B") || !strings.Contains(text, "7.920 GB") {
		t.Fatal("missing key or artifact projection")
	}
	if err := CheckResult(j, r); err != nil || r.Signature.Exceeds(j.Signature) {
		t.Fatalf("expected median exactly at latency limit: %v", err)
	}
	for _, dual := range [][]OperationCost{r.Signature.DualVerify, r.Signature.DualSign} {
		dual[1].NS++
		if !r.Signature.Exceeds(j.Signature) {
			t.Error("sub-microsecond excess rounded down")
		}
		dual[1].NS--
	}
	for name, corrupt := range map[string]func(*SignatureCosts){
		"missing SPKI":     func(m *SignatureCosts) { m.BeforePublicDER = 0 },
		"wrong SPKI":       func(m *SignatureCosts) { m.AfterPublicDER++ },
		"suite":            func(m *SignatureCosts) { m.Target = "SLH-DSA-SHAKE-128s" },
		"runtime":          func(m *SignatureCosts) { m.Toolchain = "node20.1.0" },
		"legacy length":    func(m *SignatureCosts) { m.BeforeBytes = 65 },
		"target length":    func(m *SignatureCosts) { m.AfterBytes++ },
		"missing sample":   func(m *SignatureCosts) { m.BeforeSign = m.BeforeSign[:2] },
		"empty sample":     func(m *SignatureCosts) { m.BeforeVerify = nil },
		"invalid elapsed":  func(m *SignatureCosts) { m.AfterSign[0].NS = -1 },
		"invalid CPU":      func(m *SignatureCosts) { m.AfterVerify[1].CPU = 0 },
		"elapsed overflow": func(m *SignatureCosts) { m.DualSign[2].NS = 240e9 + 1 },
		"CPU overflow":     func(m *SignatureCosts) { m.DualVerify[2].CPU = 480e6 + 1 },
	} {
		j, r := signatureFixture()
		corrupt(r.Signature)
		if !errors.Is(CheckResult(j, r), errMeasurement) {
			t.Errorf("accepted %s", name)
		}
	}
	r.Signature = nil
	if !errors.Is(CheckResult(j, r), errMeasurement) || !r.Signature.Exceeds(j.Signature) {
		t.Fatal("missing signature measurements accepted")
	}
}
