package worker

import (
	"math"
	"testing"
)

func TestDigestOperationLimits(t *testing.T) {
	// The 1 MiB workload has median 300 us latency and 600 us CPU per
	// operation. Its slowest batch is above both ceilings but is an outlier.
	m := digestFixture()
	r := Result{Passed: true, Toolchain: m.Toolchain, DigestCosts: &m}
	for _, tc := range []struct {
		wall, cpu int64
		hold      string
	}{
		{300, 600, ""},
		{0, 600, ""},
		{300, 0, ""},
		{299, 0, operationLatencyHold},
		{0, 599, operationCPUHold},
		{math.MaxInt64, math.MaxInt64, ""},
	} {
		if got := r.OperationHold(tc.wall, tc.cpu, false); got != tc.hold {
			t.Errorf("limits %d/%d: got %q, want %q", tc.wall, tc.cpu, got, tc.hold)
		}
	}
	// Make the smaller workload decisive and exceed each exact ceiling
	// by one measured unit across the entire batch.
	c := m.Cases[0]
	for i := range c.After {
		c.After[i] = OperationCost{NS: 300 * 1000 * int64(c.Batch), CPU: 600 * int64(c.Batch)}
	}
	if got := r.OperationHold(300, 600, true); got != "" {
		t.Fatal(got)
	}
	c.After[1].NS++
	c.After[2].NS++
	if got := r.OperationHold(300, 600, true); got != operationLatencyHold {
		t.Fatal("fractional latency excess lost", got)
	}
	c.After[0].CPU++
	c.After[1].CPU++
	if got := r.OperationHold(0, 600, true); got != operationCPUHold {
		t.Fatal("fractional CPU excess lost", got)
	}
}

func TestSignatureOperationLimits(t *testing.T) {
	_, r := signatureFixture()
	m := r.Signature
	for _, before := range [][]OperationCost{m.BeforeSign, m.BeforeVerify} {
		before[1] = OperationCost{NS: 200000, CPU: 95}
	}
	if got := r.OperationHold(10, 10, true); got != "" {
		t.Fatal("applied ceiling to legacy operation", got)
	}
	for name, samples := range map[string][]OperationCost{"sign": m.AfterSign, "verify": m.AfterVerify, "dual sign": m.DualSign, "dual verify": m.DualVerify} {
		t.Run(name, func(t *testing.T) {
			previous := samples[1]
			defer func() { samples[1] = previous }()
			samples[1].NS++
			if got := r.OperationHold(10, 0, false); got != operationLatencyHold {
				t.Error("missed latency excess", got)
			}
			samples[1].CPU++
			if got := r.OperationHold(0, 10, false); got != operationCPUHold {
				t.Error("missed CPU excess", got)
			}
			samples[1].CPU = 0
			if got := r.OperationHold(0, 0, true); got != operationEvidenceHold {
				t.Error("invalid sample accepted", got)
			}
		})
	}
}

func TestTagOperationLimits(t *testing.T) {
	const batch = 1024
	v := OperationCost{NS: 1000 * batch, CPU: 2 * batch}
	allocs := []uint64{7000, 7000, 7000}
	m := &TagCosts{Toolchain: "go1.25.14", Batch: batch, BeforeBytes: 64, AfterBytes: 32, Before: []OperationCost{v, v, v}, After: []OperationCost{v, v, v}, BeforeAllocs: allocs, AfterAllocs: allocs}
	r := Result{Passed: true, Toolchain: m.Toolchain, TagCosts: m}
	if got := r.OperationHold(1, 2, true); got != "" {
		t.Fatal(got)
	}
	m.After[1].NS++
	m.After[2].NS++
	if got := r.OperationHold(1, 0, true); got != operationLatencyHold {
		t.Fatal("rounded down tag latency", got)
	}
	if got := r.OperationHold(0, 1, true); got != operationCPUHold {
		t.Fatal("omitted tag CPU", got)
	}
	r.Toolchain = "go1.25.15"
	if got := r.OperationHold(0, 0, true); got != operationEvidenceHold {
		t.Fatal("accepted mismatched tag toolchain", got)
	}
	r.Toolchain = m.Toolchain
	m.Batch = 0
	if got := r.OperationHold(0, 0, true); got != operationEvidenceHold {
		t.Fatal("accepted invalid tag batch", got)
	}
}

func TestOperationLimitsFailClosed(t *testing.T) {
	m := digestFixture()
	valid := Result{Passed: true, Toolchain: m.Toolchain, DigestCosts: &m}
	if valid.OperationHold(-1, 0, false) == "" || valid.OperationHold(0, -1, false) == "" {
		t.Fatal("negative limit disabled checks")
	}
	_, sig := signatureFixture()
	for name, corrupt := range map[string]func(*Result){
		"missing":     func(r *Result) { r.DigestCosts = nil },
		"failed":      func(r *Result) { r.Passed = false },
		"toolchain":   func(r *Result) { r.Toolchain = "other" },
		"ambiguous":   func(r *Result) { r.Signature = sig.Signature },
		"incomplete":  func(r *Result) { r.DigestCosts.Cases = r.DigestCosts.Cases[:1] },
		"batch":       func(r *Result) { r.DigestCosts.Cases[0].Batch = math.MaxInt },
		"empty":       func(r *Result) { r.DigestCosts.Cases[0].After = nil },
		"nonpositive": func(r *Result) { r.DigestCosts.Cases[1].After[0].NS = 0 },
		"baseline":    func(r *Result) { r.DigestCosts.Cases[1].Before[0].CPU = 0 },
		"overflow":    func(r *Result) { r.DigestCosts.Cases[1].After[0].CPU = math.MaxInt64 },
	} {
		t.Run(name, func(t *testing.T) {
			m := digestFixture()
			r := Result{Passed: true, Toolchain: m.Toolchain, DigestCosts: &m}
			corrupt(&r)
			if r.OperationHold(0, 0, false) != "" {
				t.Fatal("unexpected hold when disabled")
			}
			if r.OperationHold(0, 0, true) != operationEvidenceHold || r.OperationHold(0, 1000, false) != operationEvidenceHold || r.OperationHold(1000, 0, false) != operationEvidenceHold {
				t.Fatal("invalid evidence accepted")
			}
		})
	}
}
