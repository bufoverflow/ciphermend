package controller

import (
	"context"
	"errors"
	"slices"

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

// Key the paid decision by the inputs it actually uses. Neither the source,
// the call graph nor this installation's credential goes into the prompt.
// An incomplete graph conservatively binds a migration decision to this HEAD.
func reviewKey(g Grant, profile model.Profile, st *State, p repair.Candidate, data map[string]string) string {
	parts := []any{model.ReviewVersion, g.Installation, g.ID, g.Profile, profile, data, p.Finding.Sources}
	if p.Signature != nil || p.Goal != nil {
		var dependencies []string
		incomplete := st.Report.Coverage.Failed > 0 || st.Report.ContextsTruncated
		for _, chunk := range st.Report.Contexts {
			for _, index := range chunk.Uses {
				if index < 0 || index >= len(st.Report.Uses) {
					incomplete = true
					continue
				}
				if st.Report.Uses[index].Path == p.Finding.Path {
					dependencies = append(dependencies, chunk.Digest)
					incomplete = incomplete || chunk.Truncated
					break
				}
			}
		}
		slices.Sort(dependencies)
		parts = append(parts, p.Files, p.Signature, p.Goal, p.Impact, dependencies)
		if incomplete || len(dependencies) == 0 {
			parts = append(parts, st.SHA)
		}
	}
	return repair.Digest(parts)
}

// A required model must return a typed program or an approved migration decision.
// No model content becomes a patch, measurement or grant of publication rights.
func (s *Service) modelReview(ctx context.Context, g Grant, st *State, p repair.Candidate, rec *Record) bool {
	required := p.Signature != nil && p.Signature.RequireModel || p.Goal != nil && p.Goal.RequireModel
	f := p.Finding
	if !required && f.Advisory == "" {
		return true
	}
	profile, ok := s.C.Profiles[g.Profile]
	if !ok {
		if required {
			rec.ModelState = "model_required"
		}
		return !required
	}
	rec.RequestedModel = profile.Name
	data := map[string]string{"module": f.Package, "from": f.Current, "to": f.Fixed, "advisory": f.Advisory}
	if required && p.Goal != nil {
		data = p.Goal.Metadata()
	} else if required {
		data = p.Signature.Metadata()
	}
	gateway := model.Gateway{Ledger: model.Ledger{DB: s.DB}, Profile: profile, Token: g.providerToken, Client: s.ModelClient}
	limit, _ := st.Config.Budget.Monthly.Nanos()
	key := reviewKey(g, profile, st, p, data)
	response, err := gateway.Review(ctx, g.ID, limit, key, data)
	rec.ReportedModel = response.Model
	rec.ChargePending = errors.Is(err, model.ErrPending)
	switch {
	case errors.Is(err, model.ErrRefused):
		rec.ModelState = "refused"
	case errors.Is(err, model.ErrRouted):
		rec.ModelState = "route_unverified"
	case errors.Is(err, model.ErrDeferred):
		st.Deferred = true
		rec.ModelState = "deferred_budget"
	case rec.ChargePending:
		rec.ModelState = "provider_charge_unresolved"
	case err != nil:
		rec.ModelState = "provider_unavailable"
	case required && p.Goal != nil:
		if _, err := p.WithProgram(response.Note); err == nil && !response.Investigation {
			rec.Program = response.Note
			rec.ModelState = "program_accepted"
			return true
		}
		rec.ModelState = "generation_deferred"
	case required:
		if response.Note == model.ProposeDualVerify && !response.Investigation {
			rec.ModelState = "dual_verifier_proposed"
			return true
		}
		rec.ModelState = "migration_deferred"
	default:
		rec.ModelState = "reviewed"
		rec.ModelNote = response.Note
		if response.Investigation {
			rec.ModelState = "investigation_suggested"
		}
	}
	// A deterministic published-advisory fix has independent evidence.
	// An explicitly model-gated proposal must stop on any other outcome.
	return !required
}
