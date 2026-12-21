package worker

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func digestFixture() DigestCosts {
	samples := func(n int64) []OperationCost {
		return []OperationCost{{NS: n * 9000, CPU: n}, {NS: n * 1000, CPU: n * 4}, {NS: n * 2000, CPU: n * 9}}
	}
	return DigestCosts{
		DigestBenchmark: DigestBenchmark{Algorithm: "sha256", Encoding: "hex", Copy: true},
		Toolchain:       "node26.15.0", BeforeBytes: 64, AfterBytes: 64,
		Cases: []DigestCase{
			{ViewBytes: 1024, BackingBytes: 2048, Batch: 1024, Before: samples(1024), After: samples(512)},
			{ViewBytes: 1 << 20, BackingBytes: 2 << 20, Batch: 8, Before: samples(800), After: samples(1200)},
		},
	}
}

func TestDigestBenchmarkIsolation(t *testing.T) {
	costs := digestFixture()
	_, j := jsFixture()
	j.Runtime, j.Regression, j.DigestBench = "node", "TestDigestContract", &costs.DigestBenchmark
	if !j.valid() {
		t.Fatal("invalid fixture")
	}
	out, err := json.Marshal(costs)
	if err != nil {
		t.Fatal(err)
	}
	run := func(_ context.Context, image string, src []byte, script string, args ...string) ([]byte, int, error) {
		if image != j.Image || src != nil || !strings.Contains(script, digestBenchmark) || !slices.Equal(args, []string{"sha256", "hex", "true"}) {
			t.Fatal("expected trusted script, empty container input and fixed benchmark arguments")
		}
		return out, 0, nil
	}
	got, err := benchmarkDigests(t.Context(), j, run)
	if err != nil {
		t.Fatal(err)
	}
	md := got.Markdown()
	for _, want := range []string{"Synthetic", "64 B before and 64 B after", "a copy", "twice as many bytes",
		"|1 KiB|2048 B|1024|Wall|2.000|1.000|-1.000|", "|1 MiB|2097152 B|8|CPU|400.000|600.000|+200.000|"} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in %s", want, md)
		}
	}
	for _, out = range [][]byte{nil, []byte("{}"), []byte("bad"), append(out, []byte(strings.Repeat(" ", 8193))...)} {
		if _, err := benchmarkDigests(t.Context(), j, run); err == nil {
			t.Error("accepted invalid benchmark output")
		}
	}
	j.DigestBench.Encoding = "hex; invalid"
	if j.valid() {
		t.Error("accepted invalid encoding")
	}
	if _, err := benchmarkDigests(t.Context(), j, nil); err == nil {
		t.Error("invalid parameters reached executor")
	}
}

func TestDigestLengths(t *testing.T) {
	m := digestFixture()
	for alg, widths := range map[string][3]int{"sha256": {64, 44, 43}, "sha384": {96, 64, 64}, "sha512": {128, 88, 86}} {
		for i, enc := range []string{"hex", "base64", "base64url"} {
			m.Algorithm, m.Encoding, m.Copy = alg, enc, false
			m.BeforeBytes, m.AfterBytes = widths[i], widths[i]
			if !m.matches(&m.DigestBenchmark, m.Toolchain) {
				t.Errorf("rejected %s %s", alg, enc)
			}
		}
	}
	m.Algorithm = "<!-- invalid -->"
	if m.valid() || !strings.Contains(m.Markdown(), "unavailable") || strings.Contains(m.Markdown(), "<!--") {
		t.Fatal("untrusted benchmark parameters reached markdown")
	}
}

func TestDigestMeasurements(t *testing.T) {
	d := digestFixture()
	var none *DigestCosts
	if !none.matches(nil, "") || none.matches(&d.DigestBenchmark, d.Toolchain) || d.matches(nil, d.Toolchain) {
		t.Fatal("invalid optional measurement handling")
	}
	for name, corrupt := range map[string]func(*DigestCosts){
		"copy":          func(m *DigestCosts) { m.Copy = false },
		"runtime":       func(m *DigestCosts) { m.Toolchain = "node20.0.0" },
		"before bytes":  func(m *DigestCosts) { m.BeforeBytes-- },
		"after bytes":   func(m *DigestCosts) { m.AfterBytes++ },
		"omitted case":  func(m *DigestCosts) { m.Cases = m.Cases[:1] },
		"view":          func(m *DigestCosts) { m.Cases[1].ViewBytes++ },
		"backing":       func(m *DigestCosts) { m.Cases[0].BackingBytes++ },
		"batch":         func(m *DigestCosts) { m.Cases[0].Batch = 0 },
		"missing":       func(m *DigestCosts) { m.Cases[1].Before = nil },
		"elapsed":       func(m *DigestCosts) { m.Cases[0].Before[0].NS = 0 },
		"CPU":           func(m *DigestCosts) { m.Cases[1].After[2].CPU = -1 },
		"elapsed bound": func(m *DigestCosts) { m.Cases[1].Before[1].NS = 240e9 + 1 },
		"CPU bound":     func(m *DigestCosts) { m.Cases[0].After[2].CPU = 480e6 + 1 },
	} {
		m := digestFixture()
		corrupt(&m)
		if m.matches(&d.DigestBenchmark, d.Toolchain) {
			t.Errorf("accepted wrong %s", name)
		}
	}
}
