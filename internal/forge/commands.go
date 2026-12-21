package forge

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var managedBranch = regexp.MustCompile(`^ciphermend/[0-9a-f]{64}$`)

func (pr pull) managed(r *Repo, bot, head string) bool {
	_, markers := replaceSection(pr.Body, "")
	return markers && !pr.Merged && pr.MergedAt == "" && pr.Head.SHA == head && managedBranch.MatchString(pr.Head.Ref) &&
		pr.Head.Ref != r.branch && pr.owned(r, bot, pr.Head.Ref)
}

// A PR's reported head can lag the branch. Both must still match the lease.
func (a *auth) managedPull(ctx context.Context, number int, bot, head string) (pull, error) {
	pr, err := a.pull(ctx, number)
	if err != nil {
		return pull{}, err
	}
	if !pr.managed(a.Repo, bot, head) {
		return pull{}, ErrStale
	}
	live, err := a.ref(ctx, pr.Head.Ref)
	if status(err, 404) || err == nil && live != head {
		return pull{}, ErrStale
	}
	return pr, err
}

// CanCommand verifies the live collaborator permission and the recorded App
// pull request. A comment, author association or role name alone grants nothing.
func (r *Repo) CanCommand(ctx context.Context, user string, number int, head string) (bool, error) {
	if !component(user) || len(user) > 100 || number <= 0 || !commitID.MatchString(head) || head == absent {
		return false, nil
	}
	a, err := r.authorize(ctx, map[string]string{"metadata": "read", "pull_requests": "read", "contents": "read"})
	if err != nil {
		return false, err
	}
	var access struct {
		Permission string
		User       struct{ Login, Type string }
	}
	err = a.rest(ctx, "GET", "/collaborators/"+url.PathEscape(user)+"/permission", nil, &access)
	if status(err, 404) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !strings.EqualFold(user, access.User.Login) || access.User.Type != "User" ||
		(access.Permission != "write" && access.Permission != "admin" && access.Permission != "maintain") {
		return false, nil
	}
	bot, err := r.client.bot(ctx)
	if err != nil {
		return false, err
	}
	_, err = a.managedPull(ctx, number, bot, head)
	if errors.Is(err, ErrStale) || status(err, 404) {
		return false, nil
	}
	return err == nil, err
}

const (
	obsoleteTitle = "[Ciphermend] Maintenance proposal no longer applies"
	obsoleteBody  = begin + "\nCiphermend closed this proposal because it no longer applies to the current default branch. No changes were merged.\n" + end
)

// CloseObsolete never deletes a branch. GitHub's PR state update has no
// expected-head field. Fence the edit with ownership, base and branch checks.
func (r *Repo) CloseObsolete(ctx context.Context, number int, head, base string) error {
	if number <= 0 || !commitID.MatchString(head) || head == absent || !commitID.MatchString(base) || base == absent {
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
	pr, err := a.managedPull(ctx, number, bot, head)
	if err != nil || pr.State == "closed" {
		return err
	}
	if pr.Base.SHA != base {
		return ErrStale
	}
	if err := a.current(ctx, base); err != nil {
		return err
	}
	if !pr.Draft {
		if err := a.invalidate(ctx, pr); err != nil {
			return err
		}
		if err := a.current(ctx, base); err != nil {
			return err
		}
	}
	before, err := a.managedPull(ctx, number, bot, head)
	if err != nil {
		return err
	}
	if before.State != "open" || !before.Draft || before.Base.SHA != base || before.Node != pr.Node || before.Head.Ref != pr.Head.Ref {
		return ErrStale
	}
	body, ok := replaceSection(before.Body, obsoleteBody)
	if !ok {
		return ErrStale
	}
	change := map[string]string{"state": "closed", "body": body}
	if strings.HasPrefix(before.Title, "[core-library] ") || strings.HasPrefix(before.Title, "[integration] ") || before.Title == "" {
		change["title"] = obsoleteTitle
	}
	var result pull
	if err := a.rest(ctx, "PATCH", fmt.Sprintf("/pulls/%d", number), change, &result); err != nil {
		return err
	}
	if result.Number != number || result.Node != pr.Node || result.Head.Ref != pr.Head.Ref || !result.managed(r, bot, head) ||
		result.State != "closed" || result.Body != body || result.Base.SHA != base {
		return ErrStale
	}
	after, err := a.managedPull(ctx, number, bot, head)
	if err != nil {
		return err
	}
	if after.State != "closed" || after.Head.Ref != pr.Head.Ref || after.Node != pr.Node {
		return ErrStale
	}
	return a.current(ctx, base)
}

// Reopen accepts only an explicitly requested closed draft. GitHub cannot
// atomically reopen and convert to draft, so refuse formerly ready work.
func (r *Repo) Reopen(ctx context.Context, number int, head string) error {
	if number <= 0 || !commitID.MatchString(head) || head == absent {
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
	pr, err := a.managedPull(ctx, number, bot, head)
	if err != nil {
		return err
	}
	if pr.State != "closed" || !pr.Draft {
		return ErrStale
	}
	change := map[string]string{"state": "open"}
	if pr.Title == obsoleteTitle {
		change["title"] = "[Ciphermend] Awaiting revalidation"
	}
	if strings.Contains(pr.Body, obsoleteBody) {
		change["body"] = strings.Replace(pr.Body, obsoleteBody, begin+"\nAwaiting a fresh review and validation.\n"+end, 1)
	}
	var result pull
	patchErr := a.rest(ctx, "PATCH", fmt.Sprintf("/pulls/%d", number), change, &result)
	// A transport error can mask a successful mutation. Reconcile on an
	// independent deadline even if the command handler was cancelled.
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	after, err := a.managedPull(cleanup, number, bot, head)
	if err != nil {
		return errors.Join(patchErr, err)
	}
	if after.Node != pr.Node || after.Head.Ref != pr.Head.Ref || after.State != "open" {
		return errors.Join(patchErr, ErrStale)
	}
	if !after.Draft {
		return errors.Join(patchErr, ErrStale, a.invalidate(cleanup, after))
	}
	if patchErr != nil {
		return patchErr
	}
	if result.Number != number || result.Node != pr.Node || !result.managed(r, bot, head) ||
		result.Head.Ref != pr.Head.Ref || result.State != "open" || !result.Draft {
		return ErrStale
	}
	return nil
}
