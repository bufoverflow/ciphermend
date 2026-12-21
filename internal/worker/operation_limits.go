package worker

import "github.com/bufoverflow/ciphermend/internal/migration"

const (
	operationEvidenceHold = "Operation measurements are missing, invalid or incomplete."
	operationLatencyHold  = "Median operation wall time exceeds the configured latency limit."
	operationCPUHold      = "Median operation CPU time exceeds the configured CPU limit."
)

// OperationHold applies absolute per-operation ceilings to every candidate
// workload, including transition paths. CheckResult separately checks
// the expected operation, toolchain and source against the validation job.
func (r Result) OperationHold(maxLatencyUS, maxCPUUS int64, require bool) string {
	if !require && maxLatencyUS == 0 && maxCPUUS == 0 {
		return ""
	}
	if maxLatencyUS < 0 || maxCPUUS < 0 {
		return "Operation limits cannot be negative."
	}
	if !r.Passed {
		return operationEvidenceHold
	}

	var latency, cpu int64
	observe := func(samples []OperationCost, batch int) {
		ns, us := costMedian(samples)
		// The matching checks bound all samples and batch sizes above zero.
		// Round up without multiplying an operator-supplied limit or dropping
		// fractional microseconds near a ceiling.
		latency = max(latency, 1+(ns-1)/1000/int64(batch))
		cpu = max(cpu, 1+(us-1)/int64(batch))
	}
	switch {
	case r.DigestCosts != nil:
		m := r.DigestCosts
		if r.Signature != nil || r.TagCosts != nil || !m.matches(&m.DigestBenchmark, r.digestToolchain()) {
			return operationEvidenceHold
		}
		for _, c := range m.Cases {
			observe(c.After, c.Batch)
		}
	case r.Signature != nil:
		m := r.Signature
		if r.TagCosts != nil || !validJSToolchain("node", r.Toolchain) || !m.matches(&migration.Signature{From: "ES256", To: m.Target}, r.Toolchain) {
			return operationEvidenceHold
		}
		for _, samples := range [][]OperationCost{m.AfterSign, m.AfterVerify, m.DualSign, m.DualVerify} {
			observe(samples, 1)
		}
	case r.TagCosts != nil:
		m := r.TagCosts
		if m.Toolchain != r.Toolchain || !m.matches(true) {
			return operationEvidenceHold
		}
		observe(m.After, m.Batch)
	default:
		return operationEvidenceHold
	}
	if maxLatencyUS > 0 && latency > maxLatencyUS {
		return operationLatencyHold
	}
	if maxCPUUS > 0 && cpu > maxCPUUS {
		return operationCPUHold
	}
	return ""
}
