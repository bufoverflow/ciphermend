package controller

import (
	"io"
	"os"
	"time"

	"github.com/bufoverflow/ciphermend/internal/gates"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

// Trust roots and verifier output come exclusively from the operator grant.
// A missing, oversized or unreadable file means no independent approval.
func coreReport(g Grant, st *State, key string, job worker.Job) *gates.Report {
	subject := gates.Subject{Repository: g.ID, Base: st.SHA, Key: key, Files: repair.Digest(job.Files), Profile: job.Profile(), Image: job.Image, Policy: st.Policy}
	return readCoreReport(g, subject)
}

func readCoreReport(g Grant, subject gates.Subject) *gates.Report {
	var data []byte
	if g.CoreEvidence != "" && g.CoreVerifier != "" {
		if f, err := os.Open(g.CoreEvidence); err == nil {
			defer f.Close()
			const limit = gates.MaxBundleBytes
			b, e := io.ReadAll(io.LimitReader(f, limit+1))
			if e == nil && len(b) <= limit {
				data = b
			}
		}
	}
	return gates.Evaluate(subject, g.CoreVerifier, data, time.Now().UTC())
}

func (r Record) coreEligible(st *State, now time.Time) bool {
	if !r.Core.Passed(now) || r.Release == nil || r.Validation == nil {
		return false
	}
	sub := r.Core.Subject
	return sub.Repository == st.ID && sub.Base == st.SHA && sub.Key == r.Key && sub.Files == r.Release.FilesDigest && sub.Profile == r.Validation.Profile && sub.Policy == st.Policy
}

func (st *State) reviewExpired(now time.Time) bool {
	for _, r := range st.Records {
		if r.Delivery.State == "ready-for-review" && r.Release != nil && r.Release.Scope == "core-library" && !r.coreEligible(st, now) {
			return true
		}
	}
	return false
}
