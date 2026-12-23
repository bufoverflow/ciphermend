package controller

import (
	"context"
	"errors"
	"slices"

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

// Key the model decision by the inputs it actually uses. Neither the module,
// the call graph nor this installation's credential goes into a hosted prompt.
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

// Only replace a candidate after its required model checks succeed.
// The protected ledger retains accepted bodies for replay. The status
// record carries only the source digest.
func (s *Service) modelReview(ctx context.Context, g Grant, st *State, target *repair.Candidate, rec *Record) bool {
	p := *target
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
	if st.modelFindings >= 10 {
		rec.ModelState = "run_limit"
		return !required
	}
	st.modelFindings++
	rec.RequestedModel = profile.Name
	data := map[string]string{"module": f.Package, "from": f.Current, "to": f.Fixed, "advisory": f.Advisory}
	if required && p.Goal != nil {
		data = p.ModelMetadata()
	} else if required {
		data = p.Signature.Metadata()
	}
	gateway := model.Gateway{Ledger: model.Ledger{DB: s.DB}, Profile: profile, Token: g.providerToken, Client: s.ModelClient, BeforeSend: s.beforeSend}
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
		var proposed repair.Candidate
		program, kind := response.Note, data["task"]
		if p.SourcePatch() {
			proposed, program, err = p.WithSource(response.Note)
			kind = "digest-patch"
			if p.Goal.GoTag() {
				kind = "go-raw-tag"
			}
		} else {
			proposed, err = p.WithProgram(program)
		}
		if err == nil && !response.Investigation {
			// A separate request sees only the contract and the checked data flow.
			// Its reply cannot substitute for a regression or signed core evidence.
			meta := map[string]string{"task": "verify-contract", "kind": kind, "program": program, "algorithm": data["algorithm"], "encoding": data["encoding"]}
			checkKey := reviewKey(g, profile, st, proposed, meta)
			verdict, e := gateway.Review(ctx, g.ID, limit, checkKey, meta)
			if e != nil || verdict.Investigation || verdict.Note != "CONTRACT_MATCH" {
				rec.ContractReview = "not-approved"
				rec.ModelState = "contract_deferred"
				if errors.Is(e, model.ErrDeferred) {
					st.Deferred = true
					rec.ModelState = "deferred_budget"
				}
				if errors.Is(e, model.ErrPending) {
					rec.ChargePending = true
					rec.ModelState = "provider_charge_unresolved"
				}
				if errors.Is(e, model.ErrRouted) {
					rec.ModelState = "route_unverified"
				}
				if errors.Is(e, model.ErrRefused) {
					rec.ModelState = "refused"
				}
				return false
			}
			rec.ContractReview = "match"
			*target = proposed
			if p.SourcePatch() {
				prefix := "JS-SHA256|"
				if p.Goal.GoTag() {
					prefix = "GO-SHA256|"
				} else if p.Goal.PythonSource() {
					prefix = "PY-SHA256|"
				} else if p.Goal.TypeScriptSource() {
					prefix = "TS-SHA256|"
					if p.Goal.TSLanguage() == "TSX" {
						prefix = "TSX-SHA256|"
					}
				}
				rec.Program = prefix + repair.Hash(proposed.Files[p.Goal.Path])
				rec.ModelState = "source_accepted"
			} else {
				rec.Program = program
				rec.ModelState = "program_accepted"
			}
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
