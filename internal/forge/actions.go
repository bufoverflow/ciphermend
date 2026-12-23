package forge

import (
	"context"
	"errors"
	"regexp"
	"strings"
)

// GitHub.com publishes the App and bot account separately at
// /apps/github-actions and /users/github-actions%5Bbot%5D.
const (
	actionsAppID = 15368
	actionsBotID = 41898282
	actionsBot   = "github-actions[bot]"
)

type actionsGrant struct {
	token, name string
	id          int64
}

// Accept both legacy and stateless GitHub App installation tokens. The prefix
// is a configuration check, never proof of the token's owner or scope.
var installationToken = regexp.MustCompile(`^ghs_[A-Za-z0-9_.=-]+$`)

// NewActions is for one trusted job using GitHub's automatic GITHUB_TOKEN.
// Take all three arguments from the job's GitHub context, never from a caller
// input, a checked-out file or a workflow secret supplied by the repository.
// Use repoID as the installation ID. Never persist this client across jobs.
func NewActions(token string, repoID int64, repoName string) (*Client, error) {
	if repoID <= 0 || !repositoryName(repoName) || !installationToken.MatchString(token) {
		return nil, errors.New("invalid GitHub Actions credentials or repository")
	}
	return &Client{
		appID: actionsAppID, base: "https://api.github.com", http: githubHTTP(),
		actions: &actionsGrant{token: token, name: repoName, id: repoID},
	}, nil
}

func (g *actionsGrant) matches(r *Repo) bool {
	return r.installation == g.id && r.id == g.id && strings.EqualFold(r.name, g.name)
}

// A metadata request against a public repository could succeed even with an
// unrelated installation token. Verify the actual token's repository grant.
func (r *Repo) verifyActionsScope(ctx context.Context) error {
	g := r.client.actions
	if !g.matches(r) {
		return ErrStale
	}
	var scope struct {
		Total        int `json:"total_count"`
		Repositories []struct {
			ID   int64
			Name string `json:"full_name"`
		}
	}
	if err := r.client.call(ctx, "GET", "/installation/repositories?per_page=2", g.token, nil, &scope); err != nil {
		return err
	}
	if scope.Total != 1 || len(scope.Repositories) != 1 || scope.Repositories[0].ID != g.id ||
		!strings.EqualFold(scope.Repositories[0].Name, g.name) {
		return ErrStale
	}
	return nil
}

// A workflow token cannot mint narrower grants. Keep dispatch, advisories
// and any future controller privileges out of this authentication path.
func (g *actionsGrant) allows(r *Repo, permissions map[string]string) bool {
	if !g.matches(r) || len(permissions) == 0 {
		return false
	}
	for name, mode := range permissions {
		switch name {
		case "metadata":
			if mode != "read" {
				return false
			}
		case "checks":
			if mode != "write" {
				return false
			}
		case "contents", "pull_requests":
			if mode != "read" && mode != "write" {
				return false
			}
		default:
			return false
		}
	}
	return true
}
