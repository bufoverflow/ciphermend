package forge

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// GitHub requires Contents write for convertPullRequestToDraft, including
// when a previous validation is withdrawn without pushing a new commit.
func (r *Repo) authorizePublication(ctx context.Context) (*auth, error) {
	return r.publicationGrant(ctx, false)
}

func (r *Repo) publicationGrant(ctx context.Context, privateOnly bool) (*auth, error) {
	return r.grant(ctx, map[string]string{"contents": "write", "pull_requests": "write", "checks": "write"}, privateOnly)
}

// Publish serializes local mutations. A pending-pr delivery is also a lease,
// returned with an error when branch creation succeeded but opening the PR
// failed. Observing a foreign head never grants a lease to replace it.
func (r *Repo) Publish(ctx context.Context, p Proposal) (Delivery, error) {
	if err := p.validate(); err != nil {
		return Delivery{}, err
	}
	lock := &r.client.publish[r.id%int64(len(r.client.publish))]
	lock.Lock()
	defer lock.Unlock()
	a, err := r.publicationGrant(ctx, p.PrivateOnly)
	if err != nil {
		return Delivery{}, err
	}
	bot, err := r.client.bot(ctx)
	if err != nil {
		return Delivery{}, err
	}
	branch := p.branch()
	pr, err := a.previous(ctx, bot, branch)
	if err != nil {
		return Delivery{}, err
	}
	if pr.State == "closed" {
		if pr.MergedAt != "" {
			return pr.delivery("merged"), nil
		}
		return pr.delivery("closed"), nil
	}
	if pr.Number == 0 {
		if p.ExpectedHead != "" && !p.PendingPR || p.PendingPR && (r.client.actions == nil || !commitID.MatchString(p.ExpectedHead)) {
			return Delivery{}, ErrStale
		}
		d, err := a.beforeCreate(ctx, bot, p)
		if err != nil || d.State != "" {
			return d, err
		}
	} else if _, ok := replaceSection(pr.Body, p.section()); !ok || !pr.owned(r, bot, branch) {
		return pr.delivery("human-adopted"), nil
	}

	old, err := a.ref(ctx, branch)
	if status(err, 404) && pr.Number == 0 {
		old = absent
	} else if err != nil {
		return Delivery{}, err
	}
	if pr.Number != 0 && old != pr.Head.SHA {
		return Delivery{}, ErrStale
	}
	if p.PendingPR && old != p.ExpectedHead {
		return Delivery{State: "human-adopted"}, nil
	}
	replay := old != absent && old != p.ExpectedHead
	var priorBase string
	if replay {
		priorBase, err = a.recoveryBase(ctx, old, bot, p, pr)
		if err != nil {
			return Delivery{}, err
		}
		if priorBase == "" {
			return pr.delivery("human-adopted"), nil
		}
	}
	if err := a.current(ctx, p.BaseSHA); err != nil {
		if errors.Is(err, ErrStale) && pr.Number != 0 && !replay {
			return Delivery{}, errors.Join(err, a.invalidate(ctx, pr))
		}
		return Delivery{}, err
	}
	tree, err := a.changeTree(ctx, p)
	if err != nil {
		return Delivery{}, err
	}
	changed := true
	if old != absent {
		c, err := a.commit(ctx, old)
		if err != nil {
			return Delivery{}, err
		}
		changed = c.Tree.SHA != tree || len(c.Parents) != 1 || c.Parents[0].SHA != p.BaseSHA
		if replay {
			priorTree := tree
			if priorBase != p.BaseSHA {
				previous := p
				previous.BaseSHA = priorBase
				priorTree, err = a.changeTree(ctx, previous)
				if err != nil {
					return Delivery{}, err
				}
			}
			if c.Tree.SHA != priorTree || len(c.Parents) != 1 || c.Parents[0].SHA != priorBase {
				return pr.delivery("human-adopted"), nil
			}
		}
	}
	if pr.Number != 0 && !pr.Draft && (changed || !p.Ready) {
		if err := a.invalidate(ctx, pr); err != nil {
			return Delivery{}, err
		}
	}
	head := old
	if changed {
		head, err = a.commitChange(ctx, p, tree)
		if err != nil {
			return Delivery{}, err
		}
		if err := a.current(ctx, p.BaseSHA); err != nil {
			return Delivery{}, err
		}
		if pr.Number != 0 {
			if _, err := a.guardedPull(ctx, pr.Number, bot, branch, old); err != nil {
				return Delivery{}, err
			}
		}
		if err := a.updateRef(ctx, branch, old, head); err != nil {
			return Delivery{}, err
		}
	}
	if err := a.current(ctx, p.BaseSHA); err != nil {
		return Delivery{}, err
	}
	if pr.Number == 0 {
		body := map[string]any{"title": p.title(), "body": p.section(), "head": branch, "base": r.branch, "draft": true}
		if err := a.rest(ctx, "POST", "/pulls", body, &pr); err != nil {
			if r.client.actions != nil {
				return Delivery{State: "pending-pr", Head: head}, err
			}
			return Delivery{}, err
		}
		if pr.Number <= 0 {
			return Delivery{}, errReply
		}
	}
	if changed && old != absent {
		err = a.waitForUpdatedPull(ctx, pr.Number, bot, branch, old, head, p.BaseSHA)
		if err != nil {
			return Delivery{}, err
		}
	}
	pr, err = a.guardedPull(ctx, pr.Number, bot, branch, head)
	if err != nil {
		return Delivery{}, err
	}
	body, ok := replaceSection(pr.Body, p.section())
	if !ok {
		return pr.delivery("human-adopted"), nil
	}
	if pr.Body != body {
		if err := a.rest(ctx, "PATCH", fmt.Sprintf("/pulls/%d", pr.Number), map[string]string{"body": body}, nil); err != nil {
			return Delivery{}, err
		}
	}
	if err := a.label(ctx, pr, p.Scope); err != nil {
		return Delivery{}, err
	}
	if !p.Ready {
		if !pr.Draft {
			if err := a.draft(ctx, pr, true); err != nil {
				return Delivery{}, err
			}
		}
		_, err := a.check(ctx, 0, validationCheck, head, "action_required", "Investigation only. Independent support or required validation is incomplete.")
		if err != nil {
			return Delivery{}, err
		}
		if a.privateOnly {
			if err := a.identity(ctx); err != nil {
				return Delivery{}, err
			}
		}
		return pr.delivery("investigation-draft"), nil
	}
	return a.promote(ctx, pr, p.BaseSHA, bot)
}

// Pull metadata can lag the ref after updateRefs. Stop immediately on a
// foreign head or ownership change. The caller rechecks both PR and ref.
func (a *auth) waitForUpdatedPull(ctx context.Context, n int, bot, branch, before, after, base string) error {
	for attempt := 0; ; attempt++ {
		pr, err := a.pull(ctx, n)
		if err != nil {
			return err
		}
		if !pr.owned(a.Repo, bot, branch) || pr.State != "open" || pr.Head.SHA != before && pr.Head.SHA != after {
			return ErrStale
		}
		if pr.Head.SHA == after && pr.Base.SHA == base {
			return nil
		}
		if err := waitForGitHub(ctx, attempt); err != nil {
			return err
		}
	}
}

func (a *auth) guardedPull(ctx context.Context, n int, bot, branch, head string) (pull, error) {
	pr, err := a.pull(ctx, n)
	if err != nil {
		return pull{}, err
	}
	if !pr.owned(a.Repo, bot, branch) || pr.State != "open" || pr.Head.SHA != head {
		return pull{}, ErrStale
	}
	// Pull metadata can lag a push. Require the live ref to agree as well.
	actual, err := a.ref(ctx, branch)
	if err != nil {
		return pull{}, err
	}
	if actual != head {
		return pull{}, ErrStale
	}
	return pr, nil
}

func (a *auth) draft(ctx context.Context, pr pull, draft bool) error {
	operation := "markPullRequestReadyForReview"
	if draft {
		operation = "convertPullRequestToDraft"
	}
	query := fmt.Sprintf(`mutation($input: %sInput!) { change: %s(input: $input) { pullRequest { id isDraft } } }`,
		strings.ToUpper(operation[:1])+operation[1:], operation)
	var result struct {
		Change struct {
			PullRequest struct {
				ID      string
				IsDraft *bool
			}
		}
	}
	if err := a.graphql(ctx, query, map[string]string{"pullRequestId": pr.Node}, &result); err != nil {
		return err
	}
	got := result.Change.PullRequest
	if got.ID != pr.Node || got.IsDraft == nil || *got.IsDraft != draft {
		return errReply
	}
	return nil
}

// GitHub readiness mutations cannot test expectedHeadOid. Fence both sides,
// then compensate for a racing push (or an ambiguous mutation result). A repo
// that permits merges without this check can still merge during the race.
func (a *auth) promote(ctx context.Context, pr pull, base, bot string) (d Delivery, err error) {
	sha := pr.Head.SHA
	check, err := a.check(ctx, 0, validationCheck, sha, "success", "The controller accepted the tested candidate against base "+base+". Ordinary repository reviews and merge rules still apply.")
	if err != nil {
		return Delivery{}, err
	}
	defer func() {
		if err == nil {
			return
		}
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		now, readErr := a.pull(cleanup, pr.Number)
		if readErr == nil && now.State == "open" && now.owned(a.Repo, bot, pr.Head.Ref) && !now.Draft {
			readErr = a.draft(cleanup, now, true)
		}
		_, checkErr := a.check(cleanup, check, validationCheck, sha, "cancelled", "Publication did not reconcile. Revalidation is required.")
		err = errors.Join(err, readErr, checkErr)
	}()
	if err := a.current(ctx, base); err != nil {
		return Delivery{}, err
	}
	before, err := a.guardedPull(ctx, pr.Number, bot, pr.Head.Ref, sha)
	if err != nil {
		return Delivery{}, err
	}
	if before.Base.SHA != base {
		return Delivery{}, ErrStale
	}
	if before.Draft {
		if err := a.draft(ctx, before, false); err != nil {
			return Delivery{}, err
		}
	}
	after, err := a.guardedPull(ctx, pr.Number, bot, pr.Head.Ref, sha)
	if err != nil {
		return Delivery{}, err
	}
	if after.Draft || after.Base.SHA != base {
		return Delivery{}, ErrStale
	}
	if err := a.current(ctx, base); err != nil {
		return Delivery{}, err
	}
	return after.delivery("ready-for-review"), nil
}

// Invalidate withdraws readiness when evidence or policy changes without a new
// candidate. Refuse a stale lease or a PR no longer managed by the App.
func (r *Repo) Invalidate(ctx context.Context, number int, expectedHead string) error {
	if number <= 0 || !commitID.MatchString(expectedHead) {
		return ErrStale
	}
	lock := &r.client.publish[r.id%int64(len(r.client.publish))]
	lock.Lock()
	defer lock.Unlock()
	a, err := r.authorizePublication(ctx)
	if err != nil {
		return err
	}
	bot, err := r.client.bot(ctx)
	if err != nil {
		return err
	}
	pr, err := a.pull(ctx, number)
	if err != nil {
		return err
	}
	if pr.State == "closed" {
		return nil
	}
	if _, ok := replaceSection(pr.Body, ""); !ok || !pr.owned(r, bot, pr.Head.Ref) || pr.Head.SHA != expectedHead {
		return ErrStale
	}
	return a.invalidate(ctx, pr)
}

func (a *auth) invalidate(ctx context.Context, pr pull) error {
	if !pr.Draft {
		if err := a.draft(ctx, pr, true); err != nil {
			return err
		}
	}
	_, err := a.check(ctx, 0, validationCheck, pr.Head.SHA, "action_required", "Previous evidence is no longer current. Revalidation is required.")
	return err
}
