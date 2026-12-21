package controller

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/releaseprep"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

type mergeRemote interface {
	MergedRepair(context.Context, int, string, string, string, string) (bool, error)
}

type Prepared struct {
	Merge    string         `json:"merge_sha"`
	Repair   int            `json:"repair_pr"`
	Status   string         `json:"status"`
	Reason   string         `json:"reason,omitempty"`
	Version  string         `json:"proposed_version,omitempty"`
	Delivery forge.Delivery `json:"release_pr,omitempty"`
	Advisory string         `json:"draft_advisory_id,omitempty"`
}

func filesMatch(root string, p *repair.ReleasePlan) bool {
	if len(p.Files) == 0 || len(p.Files) > 20 {
		return false
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer dir.Close()
	files := map[string][]byte{}
	total := int64(0)
	for _, name := range p.Files {
		if !fs.ValidPath(name) || files[name] != nil {
			return false
		}
		fi, e := dir.Lstat(name)
		if e != nil || !fi.Mode().IsRegular() {
			return false
		}
		total += fi.Size()
		if total > 4<<20 {
			return false
		}
		data, e := dir.ReadFile(name)
		if e != nil {
			return false
		}
		files[name] = data
	}
	return repair.Digest(files) == p.FilesDigest
}

func releaseEligible(st *State, r Record, now time.Time) bool {
	p, d, v := r.Release, r.Delivery, r.Validation
	return !r.Private && r.Priority == "now" && p != nil && p.Scope == "core-library" &&
		p.Status == "prepared" && p.SourceSHA == st.SHA && r.State == "ready-for-review" && d.State == r.State &&
		d.Number > 0 && len(d.Head) == 40 && v != nil && v.Passed && v.SourceSHA == st.SHA && p.ValidationDigest != "" &&
		v.Digest == p.ValidationDigest && !r.Impact.Blocked && r.Evidence == "fix-validated" && r.coreEligible(st, now)
}

// Run before the pre-merge record is reconciled away. The webhook is only
// a wake-up. GitHub and the approved file hashes must prove the exact merge.
func (s *Service) prepareMerged(ctx context.Context, g Grant, repo Remote, root, sha, policy string, st *State, now time.Time) error {
	if !g.Releases || !g.Publish || g.MirrorFor != 0 || st.SHA == "" || st.SHA == sha {
		return nil
	}
	verifier, ok := repo.(mergeRemote)
	if !ok {
		return errors.New("merge verification unavailable")
	}
	for key, r := range st.Records {
		if !releaseEligible(st, r, now) || r.Key != key {
			continue
		}
		id := repair.Digest([]any{"release-v1", g.ID, r.Delivery.Number, key, r.Delivery.Head, sha})
		if st.Prepared == nil {
			st.Prepared = map[string]Prepared{}
		}
		if st.Prepared[id].Status == "prepared" {
			continue
		}
		matched, err := verifier.MergedRepair(ctx, r.Delivery.Number, key, r.Delivery.Head, st.SHA, sha)
		if err != nil {
			return errors.New("merge verification failed")
		}
		if !matched {
			continue
		}
		prep := Prepared{Merge: sha, Repair: r.Delivery.Number, Status: "held"}
		record := func(reason string) { prep.Reason = reason; st.Prepared[id] = prep }
		if policy != st.Policy || !readCoreReport(g, r.Core.Subject).Passed(time.Now()) || !filesMatch(root, r.Release) {
			record("Merged contents or policy differ from validation.")
			continue
		}
		switch g.Severity {
		case "low", "medium", "high", "critical":
		default:
			record("An operator severity is required.")
			continue
		}
		if len(st.Prepared) >= 256 && st.Prepared[id].Merge == "" {
			return errors.New("archive completed release records before preparing more")
		}
		plan, err := releaseprep.Prepare(root, r.Delivery.Number, r.Release.Compatibility, r.Release.Recovery)
		if err != nil {
			record("Unsupported or ambiguous release conventions.")
			continue
		}
		if !st.Config.Includes("VERSION") || !st.Config.Includes("CHANGELOG.md") || st.Config.UpdateLimit("VERSION", "now") == 0 || !st.Config.PRs.Drafts {
			record("Release files or writes are outside repository policy.")
			continue
		}
		prep.Version = plan.Version
		body := fmt.Sprintf("Prepare version %s for the verified repair in #%d at `%s`. Maintainers must review affected versions, compatibility and recovery before publishing.", plan.Version, r.Delivery.Number, sha)
		body += "\n\n" + r.Impact.Markdown()
		if checkPublication(root, plan.Files, body, r.Notes) != nil {
			record("Release guard rejected the proposal.")
			continue
		}
		if !s.live(st) || !s.registryCurrent(st.Report.Registry) || !r.coreEligible(st, time.Now()) || !readCoreReport(g, r.Core.Subject).Passed(time.Now()) {
			return errRevoked
		}
		d, err := repo.Publish(ctx, forge.Proposal{Key: id, BaseSHA: sha, ExpectedHead: st.Prepared[id].Delivery.Head,
			Scope: "integration", Priority: "now", OpenLimit: st.Config.UpdateLimit("VERSION", "now"),
			Title: "Prepare release " + plan.Version, Body: body, ReleaseNotes: r.Notes, Files: plan.Files, PrivateOnly: r.PrivateOnly})
		if err != nil {
			return errors.New("release proposal requires reconciliation")
		}
		prep.Delivery = d
		if d.State != "investigation-draft" || d.Number <= 0 {
			record("Release proposal unavailable or under maintainer control.")
			continue
		}
		record("Draft advisory pending.")
		if !s.live(st) || r.PrivateOnly && !privateRepo(ctx, repo) {
			return errRevoked
		}
		head, err := repo.Head(ctx)
		if err != nil || head != sha || !s.registryCurrent(st.Report.Registry) || !r.coreEligible(st, time.Now()) || !readCoreReport(g, r.Core.Subject).Passed(time.Now()) {
			return errors.New("stale release proposal")
		}
		advisory := forge.Disclosure{Key: id, Summary: "Review proposed maintenance release " + plan.Version,
			Description: fmt.Sprintf("Verified maintenance PR #%d merged at %s. Review release PR #%d before publishing. The affected range and proposed fixed version require maintainer confirmation.", r.Delivery.Number, sha, d.Number),
			Ecosystem:   "other", Affected: "= " + plan.Previous, Fixed: plan.Version, Severity: g.Severity}
		prep.Advisory, err = s.submitDraft(ctx, st, repo, advisory)
		if err != nil {
			return err
		}
		prep.Status = "prepared"
		record("")
	}
	return nil
}
