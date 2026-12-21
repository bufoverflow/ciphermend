package controller

import (
	"cmp"
	"slices"
	"time"

	"github.com/bufoverflow/ciphermend/internal/repair"
)

type releaseEntry struct {
	Key             string             `json:"key"`
	State           string             `json:"state"`
	PR              int                `json:"pr"`
	Head            string             `json:"pr_head,omitempty"`
	Plan            repair.ReleasePlan `json:"plan"`
	RevalidateAfter []string           `json:"revalidate_after"`
}
type releaseQueue struct {
	SourceSHA string         `json:"source_sha"`
	Fresh     bool           `json:"fresh"`
	Entries   []releaseEntry `json:"entries"`
}

// Build a read-only queue. A shared file means independently checked patches
// must be serialized and validated again against the changed base.
func releases(st State, now time.Time) releaseQueue {
	q := releaseQueue{SourceSHA: st.SHA, Fresh: st.freshness(now) == "current", Entries: []releaseEntry{}}
	for key, r := range st.Records {
		if r.Release == nil || r.State == "suppressed" || r.State == "private_validation_required" || r.State == "human-adopted" || r.State == "closed" || r.State == "merged" {
			continue
		}
		entry := releaseEntry{Key: key, State: r.State, PR: r.Delivery.Number, Head: r.Delivery.Head, Plan: *r.Release, RevalidateAfter: []string{}}
		p := &entry.Plan
		switch {
		case !q.Fresh || p.SourceSHA != st.SHA:
			p.Status, p.Reason = "held", "Refresh the repository inventory and rerun validation on the current revision."
		case p.Scope == "core-library" && !r.coreEligible(&st, now):
			p.Status, p.Reason = "held", "Refresh independent core-library verification."
		case r.Validation == nil || !r.Validation.Passed || r.Validation.SourceSHA != st.SHA || p.ValidationDigest == "" || p.ValidationDigest != r.Validation.Digest || len(p.FilesDigest) != 64 || r.Evidence != "fix-validated" || r.Impact.Blocked:
			p.Status = "held"
			if p.Reason == "" {
				p.Reason = "Resolve missing validation or blocked rollout evidence."
			}
		case r.State != "ready-for-review" || r.Delivery.State != r.State || entry.PR <= 0 || len(entry.Head) != 40:
			p.Status = "held"
			if p.Reason == "" {
				p.Reason = "Wait for a validated pull request ready for review."
			}
		}
		q.Entries = append(q.Entries, entry)
	}
	slices.SortFunc(q.Entries, func(a, b releaseEntry) int {
		// Put eligible changes first, then use the stable repair key.
		return cmp.Or(cmp.Compare(b.Plan.Status, a.Plan.Status), cmp.Compare(a.Key, b.Key))
	})
	owners := map[string]string{}
	for i := range q.Entries {
		entry := &q.Entries[i]
		if entry.Plan.Status != "prepared" {
			continue
		}
		for _, name := range entry.Plan.Files {
			if prior := owners[name]; prior != "" && !slices.Contains(entry.RevalidateAfter, prior) {
				entry.RevalidateAfter = append(entry.RevalidateAfter, prior)
			}
			owners[name] = entry.Key
		}
		if len(entry.RevalidateAfter) > 0 {
			entry.Plan.Status, entry.Plan.Reason = "held", "Shared files require a fresh review after the preceding change."
		}
	}
	return q
}
