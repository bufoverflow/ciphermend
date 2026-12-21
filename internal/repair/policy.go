package repair

import (
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
)

// The operator explicitly confirms use and intent for this exact source hash.
// An advisory by itself cannot authorize a patch or choose executable content.
type PolicyBinding struct {
	Advisory    string `json:"advisory"`
	Occurrence  string `json:"occurrence"`
	Replacement string `json:"replacement"`
}

func bindPolicy(r *inventory.Report, c config.Config, recipe Recipe, before []byte) (*inventory.Decision, bool) {
	b := recipe.Policy
	if b == nil {
		return nil, !requiresBinding(r, recipe.Path)
	}
	if r.Registry == nil || !time.Now().Before(r.Registry.Expires) {
		return nil, false
	}
	for _, d := range r.Decisions {
		if d.Radius != "code" || d.RegistryDigest != r.Registry.Digest || d.MaxBytes != c.MaxReplacementBytes || d.Advisory != b.Advisory || d.Occurrence != b.Occurrence || d.Replacement != b.Replacement || c.Ignored(d.ID, d.Advisory, time.Now()) {
			continue
		}
		if inventory.CheckTransition(recipe.Path, before, []byte(recipe.Replacement), d) {
			return &d, true
		}
	}
	return nil, false
}

// Do not fall back to an unbound edit for a file with an active confirmed
// advisory. The owner must explicitly scope the intended change.
func requiresBinding(r *inventory.Report, path string) bool {
	for _, d := range r.Decisions {
		if d.Path == path && d.State == "confirmed" {
			return true
		}
	}
	return false
}
