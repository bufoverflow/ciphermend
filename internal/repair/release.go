package repair

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/worker"
)

// ReleasePlan is preparation evidence. It never grants permission to merge,
// tag, sign, publish, change a deployment, or retire a legacy verifier.
type ReleasePlan struct {
	Title            string        `json:"title"`
	Status           string        `json:"status"`
	Reason           string        `json:"reason,omitempty"`
	Scope            string        `json:"scope"`
	Mechanism        string        `json:"mechanism"`
	Compatibility    string        `json:"compatibility"`
	Recovery         string        `json:"recovery"`
	SourceSHA        string        `json:"source_sha,omitempty"`
	FilesDigest      string        `json:"files_digest,omitempty"`
	ValidationDigest string        `json:"validation_digest,omitempty"`
	Files            []string      `json:"files,omitempty"`
	Steps            []ReleaseStep `json:"steps"`
}
type ReleaseStep struct {
	ID     string `json:"id"`
	After  string `json:"after,omitempty"`
	Action string `json:"action"`
}

func (p Candidate) Release(base string, files map[string][]byte, result *worker.Result, ready bool, reason string) ReleasePlan {
	f := p.Finding
	plan := ReleasePlan{Title: f.Title, Scope: f.Scope, Mechanism: f.Mechanism, SourceSHA: base, Compatibility: p.Compatibility, Recovery: p.Recovery, Status: "held", Reason: reason}
	if len(files) > 0 {
		plan.Files = slices.Sorted(maps.Keys(files))
		plan.FilesDigest = Digest(files)
	}
	if result != nil && result.Passed && result.Digest != "" && (base == "" || result.SourceSHA == base) && len(files) > 0 {
		plan.ValidationDigest = result.Digest
		if hold := p.Hold(*result); hold != "" {
			plan.Reason = hold
		}
		if ready && plan.Reason == "" {
			plan.Status = "prepared"
		}
	}
	if plan.Status == "held" && plan.Reason == "" {
		plan.Reason = "Wait for current validation evidence and repository review eligibility."
	}
	add := func(id, text string) {
		step := ReleaseStep{ID: id, Action: text}
		if len(plan.Steps) > 0 {
			step.After = plan.Steps[len(plan.Steps)-1].ID
		}
		plan.Steps = append(plan.Steps, step)
	}
	add("review", "Verify the candidate diff, required checks and compatibility contract against the latest base before merging.")
	if f.Scope == "core-library" {
		add("downstream", "Test public API and wire compatibility with existing consumers and an independent implementation.")
	}
	add("artifact", "After merge, rebuild from the release commit, repeat validation and record the artifact digest and provenance before deployment.")
	switch {
	case p.Signature != nil:
		add("capacity", "Confirm schema, header and peer limits for both signatures. Measure production latency and allocate capacity before rollout.")
		add("readers", "Deploy the v2 reader first. Keep the authorized legacy reader available and confirm all peers can verify both components.")
		add("canary", "Canary v2 issuance for opted-in peers only. Stop issuance on verification failures or latency regressions.")
		add("issuance", "Expand issuance after compatibility, capacity and rollback checks pass.")
		add("retire", "Retire legacy verification only after outstanding v1 artifacts expire and consumers have migrated.")
	case p.Goal != nil && p.Goal.Kind == "go-raw-tag":
		add("readers", "Update tag readers and stored encodings before changing any producer. Check published known answers and compatibility.")
	case p.Goal != nil:
		add("consumers", "Identify persisted digests and caches derived from partial views. Keep existing entries available during migration.")
		add("recompute", "Recompute affected entries from the original input and verify whole-buffer and slice compatibility.")
		add("canary", "Canary the corrected reader and compare cache hit rates and digest mismatches before general rollout.")
	case f.Mechanism == "dependency-upgrade":
		add("resolve", "Re-resolve the dependency graph and refresh all published advisory records on the release commit.")
		add("compatibility", "Verify clients, stored formats and transitive dependency compatibility in staging before a canary.")
	case f.Mechanism == "workaround":
		add("mitigate", "Verify residual exposure and track the workaround removal condition before wider deployment.")
	default:
		add("compatibility", "Exercise old and new clients against the same inputs before a staged rollout.")
	}
	add("monitor", "Monitor failures and resource use through the rollback window. Record the outcome before closing the rollout.")
	return plan
}

func (p ReleasePlan) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n\n**Plan %s.**", p.Title, p.Status)
	if p.Reason != "" {
		fmt.Fprintf(&b, " %s", p.Reason)
	}
	fmt.Fprintf(&b, "\n\nCompatibility guidance\n\n%s\n\n", p.Compatibility)
	for i, step := range p.Steps {
		fmt.Fprintf(&b, "%d. %s\n", i+1, step.Action)
	}
	fmt.Fprintf(&b, "\n**Recovery**\n\n%s", p.Recovery)
	if p.FilesDigest != "" {
		fmt.Fprintf(&b, "\n\nProposed file set SHA-256 `%s`.", p.FilesDigest)
	}
	return b.String()
}
