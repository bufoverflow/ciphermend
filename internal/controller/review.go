package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func (s *Service) authorize(g Grant, c config.Config) error {
	limit, e := c.Budget.Monthly.Nanos()
	maxCost, _ := g.Ceiling.Nanos()
	if e != nil || limit > maxCost || c.Model.Profile != g.Profile {
		return errors.New("unauthorized budget or model")
	}
	if c.Execution.Backend == "github-actions" && (!g.AllowActions || s.C.Workflow == "" || s.C.BaseURL == "") || c.Execution.Backend == "hosted" && !g.AllowHosted {
		return errors.New("unauthorized backend")
	}
	if c.Validation.Profile != "auto" && c.Validation.Profile != worker.Profile && c.Validation.Profile != worker.JSProfile && c.Validation.Profile != worker.PythonProfile {
		return errors.New("unsupported validation profile")
	}
	return nil
}

func (s *Service) review(ctx context.Context, g Grant, st *State) (problem error) {
	st.modelFindings = 0
	st.Status = "snapshot_failed"
	repo, err := s.Remote(ctx, g)
	if err != nil {
		return err
	}
	root, err := os.MkdirTemp("", "ciphermend-review-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(root)
	sha, err := repo.Snapshot(ctx, root)
	if err != nil {
		return err
	}
	if s.nativeSHA != "" && sha != s.nativeSHA {
		return forge.ErrStale
	}
	if !s.live(st) {
		return errRevoked
	}
	// A new base or a failed policy/evidence refresh must never silently
	// inherit an earlier ready decision.
	defer func() {
		if problem == nil || !g.Publish || (st.Status != "config_invalid" && st.Status != "inventory_failed") {
			return
		}
		for key, rec := range st.Records {
			if rec.Delivery.State != "ready-for-review" || !s.live(st) {
				continue
			}
			err := repo.Invalidate(ctx, rec.Delivery.Number, rec.Delivery.Head)
			switch {
			case err == nil:
				rec.Delivery.State = "investigation-draft"
			case errors.Is(err, forge.ErrStale):
				rec.Delivery.State = "human-adopted"
			default:
				problem = errors.Join(problem, err)
				st.Status = "reconciliation_failed"
				continue
			}
			rec.State = rec.Delivery.State
			rec.Reason = "Repository policy or evidence could not be refreshed."
			st.Records[key] = rec
		}
	}()
	cfg, err := os.ReadFile(filepath.Join(root, config.Path))
	c, parseErr := config.Parse(cfg)
	if err != nil || parseErr != nil || s.authorize(g, c) != nil {
		st.Status = "config_invalid"
		if g.Publish {
			_ = repo.Check(ctx, sha, "action_required", "Check .github/ciphermend.yml and its approved model, budget, validation and execution profiles.")
		}
		return errors.New("invalid repository configuration")
	}
	now := time.Now().UTC()
	if st.Config.Reviews.Deep != c.Reviews.Deep || st.NextReview.IsZero() {
		st.NextReview = c.Reviews.Deep.Next(now)
	}
	st.Config = c
	st.Status = "inventory_failed"
	reg, err := s.trustedRegistry(now)
	if err != nil {
		return err
	}
	ref := registryRef(reg)
	policy := repair.Digest([]any{"core-gates-v1", ref, s.C.RegistryKey, g.CoreVerifier, g.MirrorID, g.MirrorFor, g.AllowPrivate, c, g.recipes, g.goals, model.ReviewVersion, s.C.Image, s.C.JSImage, s.C.PythonImage, s.C.Workflow, s.C.Profiles[g.Profile], worker.Profile, worker.JSProfile, worker.PythonProfile, repair.Hash(s.NPMCatalog)})
	if len(st.Current) == 1 && st.Current[0] == "push" && !c.Reviews.Push && st.Policy == policy && len(st.Records) == 0 {
		st.Status = "push_disabled"
		return nil
	}
	opts := inventory.Options{Cache: g.cache, Full: st.Policy != policy || slices.Contains(st.Current, "scheduled"), Include: c.Includes, OSVURL: s.C.OSVURL, Catalog: s.Catalog, NPMCatalog: s.NPMCatalog}
	if g.MirrorFor != 0 {
		opts.OSVURL = ""
	}
	for _, f := range st.Report.Findings {
		for _, src := range f.Sources {
			opts.PreviousIDs = append(opts.PreviousIDs, src.ID)
		}
	}
	st.Status = "inventory_failed"
	report, err := inventory.Scan(ctx, root, opts)
	if err != nil {
		return err
	}
	if err := report.ApplyRegistry(reg, time.Now().UTC(), c.MaxReplacementBytes); err != nil {
		return err
	}
	candidates, err := repair.Plan(root, c, &report, g.recipes)
	if err != nil {
		return err
	}
	if s.nativeSHA != "" {
		g.goals, err = repair.DiscoverDigestGoals(root, c, &report, g.Profile != "offline")
		if err != nil {
			return err
		}
	}
	candidates, err = repair.Generate(root, c, &report, candidates, g.goals)
	if err != nil {
		return err
	}
	st.Status = "reconciliation_failed"
	if err := s.prepareMerged(ctx, g, repo, root, sha, policy, st, now); err != nil {
		return err
	}
	old := st.Records
	st.Records = maps.Clone(old)
	st.Deferred = false
	changed := st.SHA != sha || st.Policy != policy
	active := map[string]string{}
	present := map[string]bool{}
	private := privateRepo(ctx, repo)
	if g.MirrorFor != 0 && !private {
		return errPrivacy
	}
	for _, p := range candidates {
		present[p.Key()] = true
		if permitted(p, g, private, c.Execution.Backend) && !p.Ignored(c, st.Suppressions, now) {
			// Invalidate earlier JS-only evidence for typed projects, while
			// preserving the identity of unaffected Go and JavaScript repairs.
			basis := []any{p.Finding, p.Related, p.Files, p.Runtime}
			if p.TypeScript {
				basis = append(basis, "typescript")
			}
			active[p.Key()] = repair.Digest(basis)
		}
	}
	st.Status = "reconciliation_failed"
	for k, rec := range old {
		if rec.Delivery.State == "ready-for-review" && (changed || active[k] == "" || active[k] != rec.Basis) && g.Publish {
			if !s.live(st) {
				return errRevoked
			}
			err = repo.Invalidate(ctx, rec.Delivery.Number, rec.Delivery.Head)
			if err != nil && !errors.Is(err, forge.ErrStale) {
				return err
			}
			rec.Delivery.State = "investigation-draft"
			if errors.Is(err, forge.ErrStale) {
				rec.Delivery.State = "human-adopted"
			}
		}
		if !present[k] && !rec.Private && rec.Delivery.State == "investigation-draft" && g.Publish {
			if report.Coverage.Failed != 0 || report.ContextsTruncated {
				rec.State = "needs-review"
				st.Records[k] = rec
				continue
			}
			if closer, ok := repo.(obsoleteRemote); ok {
				if !s.live(st) || !s.registryCurrent(ref) {
					return errRevoked
				}
				if err := closer.CloseObsolete(ctx, rec.Delivery.Number, rec.Delivery.Head, sha); err != nil {
					if !errors.Is(err, forge.ErrStale) {
						return err
					}
					rec.Delivery.State = "human-adopted"
					rec.State = rec.Delivery.State
				}
			}
		}
		if present[k] || rec.Delivery.State == "human-adopted" {
			st.Records[k] = rec
		} else {
			delete(st.Records, k)
		}
	}
	st.SHA, st.Report, st.InventoryAt = sha, report, time.Now().UTC()
	st.Policy = policy
	var problems []error
	requiresReview := false
	for _, p := range candidates {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !s.live(st) {
			return errRevoked
		}
		rec := Record{PrivateOnly: private, Private: p.Private, Impact: p.Impact, Key: p.Key(), FindingID: p.Finding.ID, Notes: p.Notes(), State: "investigate", Evidence: "suspected"}
		rec.Basis = active[p.Key()]
		for _, related := range p.Related {
			rec.Related = append(rec.Related, related.ID)
		}
		previous := st.Records[p.Key()]
		prior := previous.Delivery
		rec.FirstSeen = previous.FirstSeen
		if rec.FirstSeen.IsZero() || previous.Basis != rec.Basis {
			rec.FirstSeen = now
		}
		rec.Priority = "planned"
		if p.Policy != nil {
			rec.Priority = p.Policy.Priority
		}
		rec.Group = c.UpdateGroup(p.Finding.Path, p.Finding.RuleID, rec.Priority)
		rec.Recreate = previous.Recreate
		if prior.State == "human-adopted" {
			rec.Delivery = prior
			rec.State = prior.State
			st.Records[rec.Key] = rec
			continue
		}
		if p.Finding.Substantiated {
			rec.Evidence = "substantiated"
		}
		if p.Ignored(c, st.Suppressions, now) {
			rec.Delivery = prior
			rec.State = "suppressed"
			st.Records[rec.Key] = rec
			continue
		}
		if !permitted(p, g, private, c.Execution.Backend) {
			rec = Record{Key: p.Key(), Private: true}
			rec.State = "private_validation_required"
			st.Records[rec.Key] = rec
			continue
		}
		if prior.State == "ready-for-review" || prior.State == "investigation-draft" || prior.State == "pending-pr" || prior.State == "closed" && rec.Recreate {
			rec.Delivery = prior
		}
		if p.Policy != nil && rec.Priority == "planned" && prior.Number == 0 && now.Before(rec.FirstSeen.AddDate(0, 0, c.CooldownDays)) {
			rec.State = "cooldown"
			rec.Reason = "Waiting for planned migration cooldown."
			st.Records[rec.Key] = rec
			continue
		}
		if e := s.process(ctx, g, st, repo, root, p, &rec, opts); e != nil {
			problems = append(problems, e)
			rec.State = "blocked"
			if rec.Reason == "" {
				rec.Reason = "repair requires reconciliation"
			}
		}
		// Repeated checks on the same revision can lose a model decision
		// or exceed a timing limit. Never retain an earlier ready delivery.
		if rec.State == "blocked" || rec.State == "needs-review" {
			if rec.Delivery.State == "ready-for-review" && g.Publish {
				if !s.live(st) {
					return errRevoked
				}
				switch e := repo.Invalidate(ctx, rec.Delivery.Number, rec.Delivery.Head); {
				case e == nil:
					rec.Delivery.State = "investigation-draft"
				case errors.Is(e, forge.ErrStale):
					rec.Delivery.State = "human-adopted"
					rec.State = rec.Delivery.State
				default:
					problems = append(problems, e)
				}
			}
		}
		if rec.Release == nil || rec.State == "blocked" {
			plan := p.Release(st.SHA, nil, nil, false, rec.Reason)
			rec.Release = &plan
			rec.Notes = plan.Markdown()
		}
		requiresReview = requiresReview || (rec.Reason != "" && rec.State != "suppressed")
		st.Records[rec.Key] = rec
	}
	st.Status = "complete"
	conclusion := "neutral"
	if len(problems) > 0 {
		st.Status = "incomplete"
		conclusion = "action_required"
	} else if st.Deferred {
		st.Status = "deferred_budget"
	} else if requiresReview {
		st.Status = "needs-review"
		conclusion = "action_required"
	}
	if g.Publish && g.MirrorFor == 0 && s.live(st) {
		summary := fmt.Sprintf("Maintenance review %s. Inspected %d files, with %d unsupported, %d excluded and %d failed. Static inventory does not establish production reachability. See the authenticated repository report for details.", st.Status, report.Coverage.Completed, report.Coverage.Unsupported, report.Coverage.Excluded, report.Coverage.Failed)
		if e := repo.Check(ctx, sha, conclusion, summary); e != nil {
			problems = append(problems, e)
			st.Status = "check_failed"
		}
	}
	return errors.Join(problems...)
}
func (s *Service) process(ctx context.Context, g Grant, st *State, repo Remote, root string, p repair.Candidate, rec *Record, opts inventory.Options) error {
	c := st.Config
	f := p.Finding
	image := s.C.Image
	if p.Runtime == "python" {
		image = s.C.PythonImage
	} else if p.Runtime != "" {
		image = s.C.JSImage
	}
	job := p.Job(g.ID, st.SHA, image, c)
	if image == "" || c.Validation.Profile != "auto" && c.Validation.Profile != job.Profile() {
		rec.Reason = "Missing approved image or policy for validation profile " + job.Profile()
		return errors.New("validation profile unavailable")
	}
	if p.Private && g.MirrorFor != 0 {
		if _, err := s.mirrorSource(ctx, g, st, repo); err != nil {
			return err
		}
	}
	accepted := p.Private || s.modelReview(ctx, g, st, &p, rec)
	recommendation := repair.Recommend(p, st.Report, rec.ModelState, rec.ModelNote)
	rec.Recommendation = &recommendation
	if !accepted {
		rec.State = "needs-review"
		rec.Reason = "The required model proposal is unavailable. No new patch was published."
		return nil
	}
	if p.Goal != nil && p.Goal.RequireModel {
		job = p.Job(g.ID, st.SHA, image, c)
	}
	if f.Scope == "core-library" {
		rec.Core = coreReport(g, st, p.Key(), job)
	}
	publish := func(files map[string][]byte, ready bool) error {
		plan := p.Release(st.SHA, files, rec.Validation, ready, rec.Reason)
		rec.Release = &plan
		rec.Notes = plan.Markdown()
		if !g.Publish {
			return nil
		}
		if !s.live(st) {
			return errRevoked
		}
		if d := p.Policy; d != nil && (!d.Verified() || st.Report.Registry == nil || d.RegistryDigest != st.Report.Registry.Digest || d.MaxBytes != c.MaxReplacementBytes || repair.Digest(files) != repair.Digest(p.Files)) {
			return errors.New("unverified policy transition")
		}
		if !s.registryCurrent(st.Report.Registry) {
			return errors.New("registry changed during review")
		}
		head, err := repo.Head(ctx)
		if err != nil {
			return err
		}
		if head != st.SHA {
			return forge.ErrStale
		}
		body := fmt.Sprintf("**Scope** %s · **Mechanism** %s · **Evidence** %s\n\n%s\n\nEvidence basis: %s\n\nBaseline: `%s`. Validation profile: `%s`.", f.Scope, f.Mechanism, rec.Evidence, f.Description, f.Evidence, st.SHA, job.Profile())
		if d := p.Policy; d != nil {
			body += fmt.Sprintf("\n\n[Registry advisory %s](%s) · occurrence `%s` · priority %s · approved transition `%s` to `%s`.", d.Advisory, d.Source, d.Occurrence, d.Priority, d.Algorithm, d.Replacement)
		}
		if ref := st.Report.Registry; ref != nil {
			body += fmt.Sprintf("\n\nRegistry generation %d, digest `%s`.", ref.Generation, ref.Digest)
		}
		if job.Runtime == "python" {
			body += " Both snapshots require isolated Python validation and any discovered repository unittest cases."
		} else if job.Runtime != "" {
			label := map[string]string{"browser": "Chromium", "node": "Node.js", "both": "Node.js and Chromium"}[job.Runtime]
			if job.TypeScript {
				body += " Both snapshots require TypeScript type checking and tests in " + label + "."
			} else {
				body += " Required JavaScript tests run in " + label + "."
			}
		}
		if rec.ContractReview != "" {
			body += "\n\nIndependent typed contract review: `" + rec.ContractReview + "`."
		}
		if p.SourcePatch() {
			language, scope := "JavaScript", "Only the pinned function was editable."
			if p.Goal.GoTag() {
				language, scope = "Go", "The model could edit only the pinned function body. Ciphermend removed the unused hex import."
			} else if p.Goal.PythonSource() {
				language, scope = "Python", "Only the pinned function body was editable. Imports and the signature were preserved."
			} else if p.Goal.TypeScriptSource() {
				language, scope = p.Goal.TSLanguage(), "Only the Web Crypto statements were editable. Types, encoding and any JSX were preserved."
			}
			body += "\n\nModel-authored " + language + " source SHA-256 `" + repair.Hash(p.Files[p.Goal.Path]) + "`. " + scope + " Ciphermend generated the tests independently."
		}
		if rec.ModelState != "" {
			body += "\n\nModel review status `" + rec.ModelState + "`."
		}
		body += "\n\n" + recommendation.Markdown() + "\n\n" + p.ImpactMarkdown(rec.Validation)
		if rec.Validation != nil && rec.Validation.Passed {
			body += "\n\n" + measurement(*rec.Validation)
		}
		if f.Advisory != "" {
			body += fmt.Sprintf("\n\nProposed module change from `%s` to `%s`.", f.Current, f.Fixed)
			for _, src := range f.Sources {
				body += "\n\n[Published advisory " + src.ID + "](https://osv.dev/vulnerability/" + src.ID + ")"
			}
		}
		for _, related := range p.Related {
			body += "\n\nAlso covered by this update: " + related.Evidence
		}
		if f.Scope == "core-library" {
			body += "\n\n**What can go wrong** — A change inside a cryptographic library can break stored data, wire compatibility or timing guarantees even when ordinary tests pass.\n\n" + rec.Core.Markdown()
		}
		if !ready {
			if rec.Validation != nil && rec.Validation.Passed && rec.Reason != "" {
				body += "\n\n**Rollout blocked.** " + rec.Reason
			} else if rec.Validation != nil && rec.Validation.Passed {
				body += "\n\nValidation passed. Repository policy leaves promotion to a maintainer."
			} else {
				body += "\n\nInvestigation draft. The repair has not cleared all readiness conditions. " + rec.Reason
			}
		}
		approved := f.Scope == "core-library" && rec.Core.Passed(time.Now()) && rec.Core.Subject.Files == repair.Digest(files)
		if ready && f.Scope == "core-library" && !approved {
			return errors.New("independent evidence expired before publication")
		}
		if err := checkPublication(root, files, body, rec.Notes); err != nil {
			return err
		}
		privateOnly := p.Private || !f.Substantiated
		if privateOnly && !privateRepo(ctx, repo) {
			return errPrivacy
		}
		if p.Private && g.MirrorFor != 0 {
			if _, err := s.mirrorSource(ctx, g, st, repo); err != nil {
				return err
			}
		}
		if rec.Recreate && rec.Delivery.State == "closed" {
			if privateOnly {
				return errPrivacy
			}
			opener, ok := repo.(interface {
				Reopen(context.Context, int, string) error
			})
			if !ok {
				return errors.New("reopening is unavailable")
			}
			if err := opener.Reopen(ctx, rec.Delivery.Number, rec.Delivery.Head); err != nil {
				return err
			}
			rec.Delivery.State = "investigation-draft"
		}
		rec.Recreate = false
		d, err := repo.Publish(ctx, forge.Proposal{PrivateOnly: privateOnly, Priority: rec.Priority, CoreApproved: approved, Key: p.Key(), Title: f.Title, Body: body, BaseSHA: st.SHA, Scope: f.Scope, Package: f.Package, Fixed: f.Fixed, Files: files, Ready: ready, OpenLimit: c.UpdateLimit(f.Path, rec.Priority), ExpectedHead: rec.Delivery.Head, PendingPR: rec.Delivery.State == "pending-pr", ReleaseNotes: rec.Notes})
		if err != nil && s.nativeSHA != "" && d.State == "pending-pr" {
			rec.Delivery = d
		}
		if err == nil {
			rec.Delivery = d
			rec.State = d.State
			if p.Private {
				return s.privateAdvisory(ctx, g, st, repo, rec)
			}
		}
		return err
	}
	// A public draft must still have an independently scoped, allowlisted diff.
	if !p.Private && p.Goal == nil && (rec.ModelState == "investigation_suggested" || !f.Substantiated) && c.PRs.Drafts && g.Publish && rec.Delivery.Head == "" {
		rec.Reason = "Pending baseline and candidate comparison."
		if err := publish(p.Files, false); err != nil {
			return err
		}
		if rec.State != "investigation-draft" {
			return nil
		}
	}
	var result worker.Result
	var runErr error
	if c.Execution.Backend == "github-actions" {
		result, runErr = s.dispatch(ctx, repo, root, job, st)
	} else {
		result, runErr = s.Run(ctx, root, job)
	}
	resultFiles := result.Files
	valid := runErr == nil && p.Verified(job, result)
	result.Files = nil
	result.Passed = valid
	if c.Execution.Backend == "github-actions" && valid {
		result.Summary = "Actions validation passed"
	}
	rec.Validation = &result
	if !valid {
		rec.Reason = "The isolated validation profile was unavailable or its required checks did not pass."
		if c.PRs.Drafts && f.Substantiated && runErr == nil && !p.SourcePatch() {
			if err := publish(p.Files, false); err != nil {
				return err
			}
		}
		return errors.New("validation incomplete")
	}
	rec.Reason = ""
	if f.Advisory != "" {
		// Rehydrate the authoritative records immediately before eligibility.
		if err := inventory.CheckTarget(ctx, opts, f.Package, f.Fixed); err != nil {
			return err
		}
		fresh, err := inventory.Scan(ctx, root, opts)
		if err != nil {
			return err
		}
		for _, prior := range append([]inventory.Finding{f}, p.Related...) {
			if !slices.ContainsFunc(fresh.Findings, func(now inventory.Finding) bool {
				return now.ID == prior.ID && now.Fixed == prior.Fixed && now.Substantiated && repair.Digest(now.Sources) == repair.Digest(prior.Sources)
			}) {
				return errors.New("stale advisory")
			}
		}
		if job.Runtime != "" {
			updated, err := inventory.Upgrade(root, f)
			if err != nil || repair.Digest(updated) != repair.Digest(resultFiles) {
				return errors.New("stale npm proposal")
			}
		}
	}
	if f.Scope == "core-library" {
		rec.Core = coreReport(g, st, p.Key(), job)
	}
	if p.Private {
		rec.State = "needs-review"
		rec.Reason = "Private investigation requires maintainer review before disclosure."
		if !c.PRs.Drafts {
			return nil
		}
		return publish(resultFiles, false)
	}
	if f.Scope == "core-library" && !rec.Core.Passed(time.Now()) {
		rec.Reason = "Independent core-library verification is missing, expired or incomplete."
		rec.State = "needs-review"
		if !c.PRs.Drafts {
			return nil
		}
		return publish(resultFiles, false)
	}
	rec.Evidence = "fix-validated"
	rec.State = "validated"
	if reason := p.Hold(result); reason != "" {
		rec.Reason = reason
		rec.State = "needs-review"
		if !c.PRs.Drafts {
			return nil
		}
		return publish(resultFiles, false)
	}
	if s.nativeSHA != "" && p.Goal != nil {
		// Tests establish behavior but cannot establish caller intent.
		rec.State = "needs-review"
		rec.Reason = "Confirm that callers intend to hash the selected bytes. Ciphermend inferred this contract from the helper."
		if !c.PRs.Drafts {
			return nil
		}
		return publish(resultFiles, false)
	}
	return publish(resultFiles, c.PRs.Promote)
}

func measurement(r worker.Result) string {
	rows := []string{"**Build measurements** (" + r.Toolchain + ", Linux amd64, isolated cold builds). These measure the build, not production request latency.", "", "|Version|Wall time (ms)|CPU (ms)|Peak bytes|Build artifacts (bytes)|", "|---|---:|---:|---:|---:|"}
	if r.Runtime == "python" {
		rows[0] = "**Python measurements** (" + r.Toolchain + ", Linux amd64). Samples cover isolated bytecode compilation. Tests and production request latency are excluded."
	} else if r.Runtime != "" {
		rows[0] = "**JavaScript measurements** (" + r.Toolchain + ", Linux amd64). Samples cover isolated offline setup and syntax checks. Production request latency and network traffic remain unmeasured."
		if r.Compiler != "" {
			rows[0] = "**TypeScript measurements** (" + r.Toolchain + ", " + r.Compiler + ", Linux amd64). The baseline and candidate passed type checking. Samples cover offline installation, JavaScript syntax checks and TypeScript checking without emit. Test bundling, test execution and production latency are excluded."
		}
		rows[2] = "|Version|Wall time (ms)|CPU (ms)|Peak bytes|Installed tree (bytes)|"
	}
	for i, samples := range [][]worker.Sample{r.Baseline, r.Candidate} {
		for _, v := range samples {
			rows = append(rows, fmt.Sprintf("|%s|%.2f|%.2f|%d|%d|", []string{"Base", "Candidate"}[i], float64(v.LatencyNS)/1e6, float64(v.CPUMicrosec)/1e3, v.PeakBytes, v.ArtifactBytes))
		}
	}
	return strings.Join(rows, "\n")
}
