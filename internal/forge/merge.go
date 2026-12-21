package forge

import (
	"context"
	"errors"
	"strings"
	"time"
)

// MergedRepair treats a merge event as a hint. A release can only use a
// verified merge of the recorded bot PR that is still the default branch tip.
// The PR branch itself may already have been deleted after merge.
func (r *Repo) MergedRepair(ctx context.Context, number int, key, head, base, merge string) (bool, error) {
	if number <= 0 || strings.TrimSpace(key) == "" || head == base || head == merge || base == merge {
		return false, nil
	}
	for _, sha := range []string{head, base, merge} {
		if sha == absent || !commitID.MatchString(sha) {
			return false, nil
		}
	}
	a, err := r.authorize(ctx, map[string]string{"contents": "read", "pull_requests": "read"})
	if err != nil {
		return false, mergeReadError(err)
	}
	bot, err := r.client.bot(ctx)
	if err != nil {
		return false, err
	}
	pr, err := a.pull(ctx, number)
	if err != nil {
		return false, mergeReadError(err)
	}
	branch := (Proposal{Key: key}).branch()
	_, markers := replaceSection(pr.Body, "")
	when, err := time.Parse(time.RFC3339, pr.MergedAt)
	if !markers || !pr.owned(r, bot, branch) || branch == r.branch || pr.State != "closed" ||
		!pr.Merged || pr.Draft || err != nil || when.IsZero() || pr.MergeSHA != merge ||
		pr.Head.SHA != head || (pr.Base.SHA != base && pr.Base.SHA != merge) {
		return false, nil
	}
	result, err := a.commit(ctx, merge)
	if err != nil {
		return false, mergeReadError(err)
	}
	if len(result.Parents) < 1 || len(result.Parents) > 2 || result.Parents[0].SHA != base ||
		(len(result.Parents) == 2 && result.Parents[1].SHA != head) {
		return false, nil
	}
	// A squash has no second parent. Compare entire Git trees in both cases
	// so conflict resolution or extra edits cannot inherit the tested result.
	tested, err := a.commit(ctx, head)
	if err != nil {
		return false, mergeReadError(err)
	}
	if len(tested.Parents) != 1 || tested.Parents[0].SHA != base ||
		tested.Tree.SHA == absent || tested.Tree.SHA != result.Tree.SHA {
		return false, nil
	}
	if err := a.current(ctx, merge); err != nil {
		return false, mergeReadError(err)
	}
	return true, nil
}

func mergeReadError(err error) error {
	if errors.Is(err, ErrStale) || status(err, 404) {
		return nil
	}
	return err
}
