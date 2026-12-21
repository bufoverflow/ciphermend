package controller

import (
	"strings"
	"testing"
)

func TestOperationRequirementsHoldUnmeasuredWork(t *testing.T) {
	for _, setting := range []string{"require_operations: true", "operation_latency_us: 1000", "operation_cpu_us: 1000"} {
		t.Run(setting, func(t *testing.T) {
			s, r, st := setupReview(t)
			g := s.Grants[1]
			g.recipes[0].Scope = "integration"
			g.recipes[0].Mechanism = "usage-repair"
			r.config = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\nvalidation:\n  limits:\n    " + setting + "\n"
			if err := s.review(t.Context(), g, &st); err != nil {
				t.Fatal(err)
			}
			if len(r.published) != 2 || r.published[1].Ready || st.Status != "needs-review" {
				t.Fatal("unmeasured change became ready")
			}
			rec := st.Records[r.published[1].Key]
			if !rec.Validation.Passed || rec.Release.Status != "held" || rec.Reason == "" || !strings.Contains(r.published[1].Body, rec.Reason) {
				t.Fatal("missing operational hold")
			}
		})
	}
}
