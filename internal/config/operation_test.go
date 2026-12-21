package config

import "testing"

func TestOperationLimits(t *testing.T) {
	const head = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\nvalidation:\n  limits:\n"
	c, err := Parse([]byte(head + "    operation_latency_us: 60000000\n    operation_cpu_us: 1\n    require_operations: true\n"))
	if err != nil || c.Validation.Limits.OperationCPU != 1 || c.Validation.Limits.OperationLatency != 60000000 || !c.Validation.Limits.RequireMeasurements {
		t.Fatal(c, err)
	}
	for _, bad := range []string{"operation_cpu_us: -1", "operation_latency_us: 60000001", "operation_cpu_us: 0.75", "operation_latency_us: '12'", "require_operations: 'yes'", "require_operations: yes"} {
		if _, err := Parse([]byte(head + "    " + bad + "\n")); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
