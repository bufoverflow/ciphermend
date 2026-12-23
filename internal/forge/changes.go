package forge

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"
)

const absent = "0000000000000000000000000000000000000000"

// Build from the verified base tree, never from a branch with unknown edits.
// Preserve modes of tracked files and forbid implicit directory replacement.
func (a *auth) changeTree(ctx context.Context, p Proposal) (string, error) {
	base, err := a.manifest(ctx, p.BaseSHA)
	if err != nil {
		return "", err
	}
	var changes []map[string]string
	for _, name := range slices.Sorted(maps.Keys(p.Files)) {
		b := p.Files[name]
		mode := "100644"
		if old, ok := base.Files[name]; ok {
			if old.SHA == blobID(b) {
				continue
			}
			mode = old.Mode
		} else {
			for file := range base.Files {
				if strings.HasPrefix(file, name+"/") || strings.EqualFold(name, file) {
					return "", ErrUnsupported
				}
			}
			for d := path.Dir(name); d != "."; d = path.Dir(d) {
				if _, ok := base.Files[d]; ok {
					return "", ErrUnsupported
				}
				if _, ok := p.Files[d]; ok {
					return "", ErrUnsupported
				}
			}
		}
		changes = append(changes, map[string]string{"path": name, "mode": mode, "type": "blob", "content": string(b)})
	}
	if len(changes) == 0 {
		return "", errors.New("empty repair diff")
	}
	var next oid
	if err := a.rest(ctx, "POST", "/git/trees", map[string]any{"base_tree": base.SHA, "tree": changes}, &next); err != nil {
		return "", err
	}
	if !commitID.MatchString(next.SHA) || next.SHA == base.SHA {
		return "", errReply
	}
	return next.SHA, nil
}

// Return the verified parent of an interrupted publication. The caller must
// reconstruct and compare the entire tree against this parent before reuse.
func (a *auth) recoveryBase(ctx context.Context, sha, bot string, p Proposal, pr pull) (string, error) {
	var result struct {
		SHA    string
		Commit struct {
			Message      string
			Verification struct{ Verified bool }
		}
		Author, Committer account
		Parents           []oid
	}
	if err := a.rest(ctx, "GET", "/commits/"+sha, nil, &result); err != nil {
		return "", err
	}
	if result.SHA != sha || !result.Commit.Verification.Verified || result.Commit.Message != p.message() ||
		len(result.Parents) != 1 || !commitID.MatchString(result.Parents[0].SHA) {
		return "", nil
	}
	parent := result.Parents[0].SHA
	if result.Committer.isBot(a.Repo, bot) && parent == p.BaseSHA {
		return parent, nil
	}
	// A repository can allow branch creation while denying Actions-created
	// PRs. GitHub signs these commits as web-flow. Require the latest ref
	// activity as independent evidence of who actually created the branch.
	// Publish also reconstructs the full tree, including on an older base.
	if a.client.actions != nil && pr.Number == 0 && p.ExpectedHead == "" &&
		result.Committer.Login == "web-flow" && result.Author.isBot(a.Repo, bot) {
		ref := "refs/heads/" + p.branch()
		var events []struct {
			Kind               string `json:"activity_type"`
			Ref, Before, After string
			Actor              account
		}
		if err := a.rest(ctx, "GET", "/activity?ref="+url.QueryEscape(ref)+"&direction=desc&per_page=1", nil, &events); err != nil {
			return "", err
		}
		if len(events) == 1 && events[0].Ref == ref && events[0].Kind == "branch_creation" &&
			events[0].Before == absent && events[0].After == sha && events[0].Actor.isBot(a.Repo, bot) {
			return parent, nil
		}
		return "", nil
	}
	// For GitHub-signed commits the committer can be web-flow. Neither that
	// signature nor a matching author alone proves who updated the branch.
	// Require the App's exact transition from the previously recorded head.
	if !pr.Draft || pr.Node == "" || p.ExpectedHead == "" || result.Committer.Login != "web-flow" ||
		!result.Author.isBot(a.Repo, bot) {
		return "", nil
	}
	const history = `query($input: ID!) {
	  node(id: $input) { ... on PullRequest {
	    timelineItems(last: 1, itemTypes: [HEAD_REF_FORCE_PUSHED_EVENT]) {
	      nodes { ... on HeadRefForcePushedEvent {
	        actor { login __typename } beforeCommit { oid } afterCommit { oid }
	      } }
	    }
	  } }
	}`
	var data struct {
		Node struct {
			TimelineItems struct {
				Nodes []struct {
					Actor struct {
						Login string
						Type  string `json:"__typename"`
					}
					BeforeCommit, AfterCommit struct{ OID string }
				}
			}
		}
	}
	if err := a.graphql(ctx, history, pr.Node, &data); err != nil {
		return "", err
	}
	events := data.Node.TimelineItems.Nodes
	if len(events) != 1 || events[0].Actor.Type != "Bot" || events[0].Actor.Login != strings.TrimSuffix(bot, "[bot]") ||
		events[0].BeforeCommit.OID != p.ExpectedHead || events[0].AfterCommit.OID != sha {
		return "", nil
	}
	return parent, nil
}

func (p Proposal) message() string {
	return p.title() + "\n\nCiphermend-Repair: " + p.branch()
}

func (a *auth) commitChange(ctx context.Context, p Proposal, tree string) (string, error) {
	var created commit
	req := map[string]any{"message": p.message(), "parents": []string{p.BaseSHA}, "tree": tree}
	if err := a.rest(ctx, "POST", "/git/commits", req, &created); err != nil {
		return "", err
	}
	if !commitID.MatchString(created.SHA) || created.Tree.SHA != tree || len(created.Parents) != 1 || created.Parents[0].SHA != p.BaseSHA {
		return "", errReply
	}
	return created.SHA, nil
}

// GitHub's REST ref update lacks an expected-head condition. GraphQL updateRefs
// supports both create-if-absent and force-with-lease in one atomic mutation.
func (a *auth) updateRef(ctx context.Context, branch, before, after string) error {
	if !strings.HasPrefix(branch, branchPrefix) || branch == a.branch ||
		!commitID.MatchString(before) || !commitID.MatchString(after) || after == absent {
		return ErrStale
	}
	const mutation = `mutation($input: UpdateRefsInput!) { updateRefs(input: $input) { clientMutationId } }`
	input := map[string]any{
		"repositoryId": a.node, "clientMutationId": after,
		"refUpdates": []map[string]any{{"name": "refs/heads/" + branch, "beforeOid": before, "afterOid": after, "force": before != absent}},
	}
	var result struct {
		UpdateRefs struct{ ClientMutationID string }
	}
	if err := a.graphql(ctx, mutation, input, &result); err != nil {
		return fmt.Errorf("conditional ref update: %w", err)
	}
	if result.UpdateRefs.ClientMutationID != after {
		return errReply
	}
	for attempt := 0; ; attempt++ {
		actual, err := a.ref(ctx, branch)
		if err != nil && !(before == absent && status(err, 404)) {
			return err
		}
		if actual == after {
			return nil
		}
		if err == nil && actual != before {
			return ErrStale
		}
		if err := waitForGitHub(ctx, attempt); err != nil {
			return err
		}
	}
}

// Only retry reads of the known previous value after a confirmed ref write.
func waitForGitHub(ctx context.Context, attempt int) error {
	if attempt >= 5 {
		return ErrStale
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(200 * time.Millisecond << attempt):
		return nil
	}
}
