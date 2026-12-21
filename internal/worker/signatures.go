package worker

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/migration"
)

//go:embed signatures.cjs
var signatureBenchmark string

type OperationCost struct {
	NS  int64 `json:"latency_ns"`
	CPU int64 `json:"cpu_us"`
}

type SignatureCosts struct {
	BeforePublicDER int64           `json:"before_public_der"`
	AfterPublicDER  int64           `json:"after_public_der"`
	Target          string          `json:"target"`
	Toolchain       string          `json:"toolchain"`
	BeforeBytes     int64           `json:"before_bytes"`
	AfterBytes      int64           `json:"after_bytes"`
	BeforeSign      []OperationCost `json:"before_sign"`
	BeforeVerify    []OperationCost `json:"before_verify"`
	AfterSign       []OperationCost `json:"after_sign"`
	AfterVerify     []OperationCost `json:"after_verify"`
	DualSign        []OperationCost `json:"dual_sign"`
	DualVerify      []OperationCost `json:"dual_verify"`
}

func benchmarkSignatures(ctx context.Context, j Job, run executor) (*SignatureCosts, error) {
	script := "set -eu\nexec node --input-type=commonjs - \"$1\" <<'BENCHMARK'\n" + signatureBenchmark + "\nBENCHMARK\n"
	out, code, err := run(ctx, j.Image, nil, script, j.Signature.To)
	var costs SignatureCosts
	if err != nil || code != 0 || len(out) > 8192 || json.Unmarshal(out, &costs) != nil {
		return nil, fmt.Errorf("isolated signature benchmark unavailable for %s", j.Signature.To)
	}
	return &costs, nil
}

func (m *SignatureCosts) matches(s *migration.Signature, toolchain string) bool {
	if s == nil || m == nil {
		return m == nil && s == nil
	}
	if !s.Valid() || m.Toolchain != toolchain || m.Target != s.To || m.BeforeBytes != 64 || m.AfterBytes != s.RawBytes() {
		return false
	}
	// SPKI bytes from the pinned Node worker. A different representation
	// needs independent validation before its storage estimate can be used.
	width := map[string]int64{"128": 50, "192": 66, "256": 82}
	if m.BeforePublicDER != 91 || m.AfterPublicDER != width[s.To[len(s.To)-4:len(s.To)-1]] {
		return false
	}
	for _, samples := range [][]OperationCost{m.BeforeSign, m.BeforeVerify, m.AfterSign, m.AfterVerify, m.DualSign, m.DualVerify} {
		if len(samples) != repeats {
			return false
		}
		for _, sample := range samples {
			if sample.NS <= 0 || sample.CPU <= 0 || sample.NS > 240e9 || sample.CPU > 480e6 {
				return false
			}
		}
	}
	return true
}

func costMedian(samples []OperationCost) (int64, int64) {
	times, cpu := make([]int64, 0, len(samples)), make([]int64, 0, len(samples))
	for _, s := range samples {
		times = append(times, s.NS)
		cpu = append(cpu, s.CPU)
	}
	slices.Sort(times)
	slices.Sort(cpu)
	return times[len(times)/2], cpu[len(cpu)/2]
}

// Exceeds checks the measured transition, including both signatures.
// Missing evidence is handled separately by CheckResult.
func (m *SignatureCosts) Exceeds(s *migration.Signature) bool {
	if s == nil || m == nil || !m.matches(s, m.Toolchain) {
		return s != nil
	}
	sign, _ := costMedian(m.DualSign)
	verify, _ := costMedian(m.DualVerify)
	return s.MaxDualSignUS > 0 && (sign+999)/1000 > s.MaxDualSignUS || s.MaxDualVerifyUS > 0 && (verify+999)/1000 > s.MaxDualVerifyUS
}

func (m *SignatureCosts) Markdown() string {
	if m == nil || !m.matches(&migration.Signature{From: "ES256", To: m.Target}, m.Toolchain) {
		return "Signature operation timings are unavailable.\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Measured DER public key storage (SPKI) is %d B for ES256, %d B for %s, and %d B for the pair. This is per key set, separate from signature storage.\n\n", m.BeforePublicDER, m.AfterPublicDER, m.Target, m.BeforePublicDER+m.AfterPublicDER)
	fmt.Fprintf(&b, "At one million artifacts, raw signatures occupy %.3f GB before migration, %.3f GB for the target and %.3f GB during dual issuance. These decimal estimates exclude indexes, encoding and replicas.\n\n", float64(m.BeforeBytes)/1000, float64(m.AfterBytes)/1000, float64(m.BeforeBytes+m.AfterBytes)/1000)
	b.WriteString("Median of three operations on a 1 KiB payload with ephemeral keys in an isolated Node.js worker. Wall time and process CPU in microseconds. Key generation, transport, storage and production latency are excluded.\n\n")
	b.WriteString("|Operation|ES256|" + m.Target + "|Both during rollout|Rollout delta|\n|---|---:|---:|---:|---:|\n")
	for _, op := range []struct {
		name    string
		a, b, c []OperationCost
	}{{"Sign", m.BeforeSign, m.AfterSign, m.DualSign}, {"Verify", m.BeforeVerify, m.AfterVerify, m.DualVerify}} {
		a, x := costMedian(op.a)
		d, y := costMedian(op.b)
		c, z := costMedian(op.c)
		fmt.Fprintf(&b, "|%s wall|%.2f|%.2f|%.2f|%+.2f|\n", op.name, float64(a)/1000, float64(d)/1000, float64(c)/1000, float64(c-a)/1000)
		fmt.Fprintf(&b, "|%s CPU|%d|%d|%d|%+d|\n", op.name, x, y, z, z-x)
	}
	return b.String()
}
