package worker

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

//go:embed testdata/tagcost.go
var tagBenchmark []byte

// All samples, including heap allocation counts, are totals for Batch calls.
type TagCosts struct {
	Toolchain    string          `json:"toolchain"`
	Batch        int             `json:"batch"`
	BeforeBytes  int             `json:"before_bytes"`
	AfterBytes   int             `json:"after_bytes"`
	Before       []OperationCost `json:"before"`
	After        []OperationCost `json:"after"`
	BeforeAllocs []uint64        `json:"before_allocs"`
	AfterAllocs  []uint64        `json:"after_allocs"`
}

const tagScript = setup + "exec go run -buildvcs=false tagcost.go\n"

func benchmarkTags(ctx context.Context, j Job, run executor) (*TagCosts, error) {
	if !j.TagBench || !j.valid() {
		return nil, errContract
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The fresh sandbox receives only the trusted program. Never reuse the
	// repository archive, module files or source-controlled inputs here.
	archive, err := (snapshot{"tagcost.go": tagBenchmark}).encode()
	if err != nil {
		return nil, err
	}
	out, code, err := run(ctx, j.Image, archive, tagScript)
	var m TagCosts
	if err != nil || code != 0 || len(out) > 8192 || json.Unmarshal(out, &m) != nil || !m.matches(true) {
		return nil, errors.New("isolated raw tag benchmark unavailable")
	}
	return &m, nil
}

func (m *TagCosts) matches(want bool) bool {
	if m == nil || !want {
		return m == nil && !want
	}
	if !toolchainPattern.MatchString(m.Toolchain) || m.Batch != 1024 || m.BeforeBytes != 64 || m.AfterBytes != 32 {
		return false
	}
	for _, samples := range [][]OperationCost{m.Before, m.After} {
		if len(samples) != repeats {
			return false
		}
		for _, sample := range samples {
			if sample.NS <= 0 || sample.NS > 240e9 || sample.CPU <= 0 || sample.CPU > 480e6 {
				return false
			}
		}
	}
	for _, allocs := range [][]uint64{m.BeforeAllocs, m.AfterAllocs} {
		if len(allocs) != repeats {
			return false
		}
		for _, n := range allocs {
			if n == 0 || n > 1<<30 {
				return false
			}
		}
	}
	return true
}

func (m *TagCosts) Markdown() string {
	if !m.matches(true) {
		return "Raw tag operation timings are unavailable.\n"
	}
	var out strings.Builder
	fmt.Fprintf(&out, "Synthetic Go HMAC-SHA-256 benchmark (%s, 1 KiB messages). Hexadecimal output measured %d B before and binary output %d B after. One million stored tags save %d MB before indexes or encoding. Text-only readers need an explicit conversion.\n\n", m.Toolchain, m.BeforeBytes, m.AfterBytes, m.BeforeBytes-m.AfterBytes)
	fmt.Fprintf(&out, "Median per operation across three batches of %d calls per version after warm-up in one isolated worker process. Scheduling and garbage collection can affect short samples. Heap allocation counts include process overhead. Production request latency remains unknown.\n\n", m.Batch)
	out.WriteString("|Metric|Before|After|Delta|\n|---|---:|---:|---:|\n")
	row := func(name string, a, b int64, scale int) {
		unit := float64(m.Batch * scale)
		fmt.Fprintf(&out, "|%s|%.3f|%.3f|%+.3f|\n", name, float64(a)/unit, float64(b)/unit, float64(b-a)/unit)
	}
	beforeNS, beforeCPU := costMedian(m.Before)
	afterNS, afterCPU := costMedian(m.After)
	row("Wall (µs)", beforeNS, afterNS, 1000)
	row("Process CPU (µs)", beforeCPU, afterCPU, 1)
	median := func(values []uint64) int64 {
		v := slices.Clone(values)
		slices.Sort(v)
		return int64(v[len(v)/2])
	}
	row("Heap allocations", median(m.BeforeAllocs), median(m.AfterAllocs), 1)
	return out.String()
}
