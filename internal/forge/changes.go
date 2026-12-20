package forge

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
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

// Recover an interrupted publication only when GitHub verified the App as
// committer and the exact base, tree and delivery key still match. An arbitrary
// author string or a bot-looking branch is never sufficient to grant ownership.
func (a *auth) recoverable(ctx context.Context, sha, bot string, p Proposal) (bool, error) {
	var result struct {
		SHA    string
		Commit struct {
			Message      string
			Verification struct{ Verified bool }
		}
		Committer struct{ Login, Type string }
		Parents   []oid
	}
	if err := a.rest(ctx, "GET", "/commits/"+sha, nil, &result); err != nil {
		return false, err
	}
	return result.SHA == sha && result.Committer.Type == "Bot" && result.Committer.Login == bot && result.Commit.Verification.Verified &&
		result.Commit.Message == p.message() && len(result.Parents) == 1 && result.Parents[0].SHA == p.BaseSHA, nil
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
	actual, err := a.ref(ctx, branch)
	if err != nil {
		return err
	}
	if actual != after {
		return ErrStale
	}
	return nil
}
