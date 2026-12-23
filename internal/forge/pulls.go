package forge

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"unicode/utf8"
)

// Proposal contains the complete controller-approved changes relative to BaseSHA.
// Files are full UTF-8 file contents. Ready is the controller's acceptance decision,
// never a field populated from an unverified worker response.
type Proposal struct {
	Key, Title, Body, BaseSHA, Scope, Package, Fixed, ExpectedHead string
	ReleaseNotes                                                   string
	Priority                                                       string
	Files                                                          map[string][]byte
	Ready                                                          bool
	PendingPR                                                      bool // Prior creation failed after a confirmed branch write.
	PrivateOnly                                                    bool
	CoreApproved                                                   bool // Controller verified independent evidence for this exact patch.
	OpenLimit                                                      int
}

type Delivery struct {
	Number int    `json:"number"`
	URL    string `json:"url"`
	Head   string `json:"head"`
	State  string `json:"state"`
}

const (
	branchPrefix = "ciphermend/"
	begin        = "<!-- ciphermend:begin -->"
	end          = "<!-- ciphermend:end -->"
	urgentMarker = "<!-- ciphermend:priority:now -->"
)

func (p Proposal) branch() string {
	return fmt.Sprintf("%s%x", branchPrefix, sha256.Sum256([]byte(p.Key)))
}

func (p Proposal) title() string {
	prefix := "[" + p.Scope + "] "
	return prefix + strings.TrimPrefix(p.Title, prefix)
}

// Reject common control files even inside a nested project. The controller
// must also restrict writes to the exact paths authorized for the finding.
func protectedPath(file string) bool {
	file = strings.ToLower(file)
	for part := range strings.SplitSeq(file, "/") {
		switch part {
		case ".github", ".gitlab", ".circleci", ".buildkite", ".azure-pipelines", ".ci", "ci", ".husky", ".githooks",
			".gitmodules", ".gitattributes", "codeowners", "owners", "owners_aliases":
			return true
		}
	}
	name := path.Base(file)
	switch name {
	case "bitbucket-pipelines.yml", "cloudbuild.yaml", "cloudbuild.yml", "appveyor.yml", "appveyor.yaml",
		"buildfile", "buildkite.yml", "buildkite.yaml", "cmakelists.txt", "configure", "configure.ac",
		"gnumakefile", "gradlew", "mvnw", "pom.xml", "rakefile", "setup.py", "workspace", "workspace.bazel":
		return true
	}
	switch path.Ext(name) {
	case ".sh", ".bash", ".zsh", ".cmd", ".bat", ".ps1", ".mk", ".cmake", ".gradle", ".bzl", ".dockerfile":
		return true
	}
	for _, stem := range []string{".gitlab-ci", ".travis", ".drone", "azure-pipelines", "jenkinsfile", "build",
		"dockerfile", "containerfile", "makefile", "taskfile", "settings.gradle", "gulpfile", "gruntfile"} {
		if name == stem || strings.HasPrefix(name, stem+".") {
			return true
		}
	}
	return false
}

func (p Proposal) validate() error {
	if p.Priority != "" && p.Priority != "planned" && p.Priority != "now" {
		return errors.New("invalid proposal priority")
	}
	if p.Ready && p.Scope == "core-library" && !p.CoreApproved {
		return errors.New("core-library promotion requires independent verification")
	}
	if p.Key == "" || p.OpenLimit < 0 || !commitID.MatchString(p.BaseSHA) || p.ExpectedHead != "" && !commitID.MatchString(p.ExpectedHead) ||
		p.Scope != "integration" && p.Scope != "core-library" || len(p.Files) == 0 || len(p.Files) > 20 ||
		strings.TrimSpace(p.Title) == "" || len(p.title()) > 256 || strings.ContainsAny(p.Title, "\r\n") || strings.TrimSpace(p.Body) == "" ||
		strings.Contains(p.Body+p.ReleaseNotes, "<!-- ciphermend:") || len(p.section()) > 65535 {
		return errors.New("invalid GitHub publication proposal")
	}
	total := 0
	for file, data := range p.Files {
		total += len(data)
		if !validPath(file) || protectedPath(file) ||
			!utf8.Valid(data) || total > 4<<20 || data == nil {
			return errors.New("invalid or protected candidate file")
		}
	}
	return nil
}

func (p Proposal) section() string {
	body := strings.TrimSpace(p.Body)
	if p.Priority == "now" {
		body = urgentMarker + "\n" + body
	}
	if p.ReleaseNotes != "" {
		body += "\n\n## Release preparation\n\n" + strings.TrimSpace(p.ReleaseNotes)
	}
	return begin + "\n" + body + "\n" + end
}

// Prior releases have no priority marker. A marker in a maintainer's text
// outside the managed region cannot promote a PR to the urgent pool.
func (pr pull) urgent() bool {
	if _, ok := replaceSection(pr.Body, ""); !ok {
		return false
	}
	_, section, _ := strings.Cut(pr.Body, begin)
	return strings.HasPrefix(strings.TrimSpace(section), urgentMarker+"\n")
}

// Refuse to edit the body if a maintainer removed or duplicated a boundary.
func replaceSection(body, section string) (string, bool) {
	i, j := strings.Index(body, begin), strings.Index(body, end)
	if i < 0 || j <= i || strings.Count(body, begin) != 1 || strings.Count(body, end) != 1 {
		return "", false
	}
	body = body[:i] + section + body[j+len(end):]
	return body, len(body) <= 65535
}

type side struct {
	Ref, SHA string
	Repo     struct{ ID int64 }
}

type account struct {
	ID          int64
	Login, Type string
}

func (u account) isBot(r *Repo, bot string) bool {
	return u.Type == "Bot" && u.Login == bot && (r.client.actions == nil || u.ID == actionsBotID && bot == actionsBot)
}

type pull struct {
	Number             int
	Node               string `json:"node_id"`
	URL                string `json:"html_url"`
	User               account
	Head, Base         side
	Title, Body, State string
	MergedAt           string `json:"merged_at"`
	MergeSHA           string `json:"merge_commit_sha"`
	Merged             bool
	Draft              bool
	Labels             []struct{ Name string }
}

func (pr pull) delivery(state string) Delivery {
	return Delivery{Number: pr.Number, URL: pr.URL, Head: pr.Head.SHA, State: state}
}
func (pr pull) owned(r *Repo, bot, branch string) bool {
	// Other workflows share the Actions account. Require our full branch
	// format and managed section even on subsequent readiness checks.
	if r.client.actions != nil {
		if _, ok := replaceSection(pr.Body, ""); !ok || !managedBranch.MatchString(branch) || branch == r.branch {
			return false
		}
	}
	return pr.User.isBot(r, bot) && pr.Head.Repo.ID == r.id && pr.Base.Repo.ID == r.id &&
		pr.Head.Ref == branch && strings.HasPrefix(branch, branchPrefix) && pr.Base.Ref == r.branch && pr.Node != ""
}

func (a *auth) pull(ctx context.Context, number int) (pull, error) {
	var pr pull
	if err := a.rest(ctx, "GET", fmt.Sprintf("/pulls/%d", number), nil, &pr); err != nil {
		return pr, err
	}
	if pr.Number != number || (pr.State != "open" && pr.State != "closed") || !commitID.MatchString(pr.Head.SHA) {
		return pr, errReply
	}
	return pr, nil
}

// Look up closed work by stable branch before considering any new delivery.
// A missing or edited description does not override a maintainer dismissal.
func (a *auth) previous(ctx context.Context, bot, branch string) (pull, error) {
	owner, _, _ := strings.Cut(a.name, "/")
	var prs []pull
	query := "/pulls?state=all&head=" + url.QueryEscape(owner+":"+branch) + "&sort=created&direction=desc&per_page=100"
	if err := a.rest(ctx, "GET", query, nil, &prs); err != nil {
		return pull{}, err
	}
	for _, pr := range prs {
		if pr.Head.Ref == branch && (pr.State == "open" || pr.User.Login == bot) {
			return a.pull(ctx, pr.Number)
		}
	}
	if len(prs) == 100 {
		return pull{}, ErrUnsupported
	}
	return pull{}, nil
}

// Check the actual proposed module file in the PR diff. Do not infer equivalence
// from bot-like branch names, PR titles, or a version substring.
func (a *auth) equivalent(ctx context.Context, pr pull, p Proposal) (bool, error) {
	if pr.Base.Ref != a.branch || pr.User.Type != "Bot" ||
		(pr.User.Login != "dependabot[bot]" && pr.User.Login != "renovate[bot]") || p.Package == "" || p.Fixed == "" {
		return false, nil
	}
	for page := 1; page <= 30; page++ {
		var files []struct{ Filename, SHA, Patch, Status string }
		if err := a.rest(ctx, "GET", fmt.Sprintf("/pulls/%d/files?per_page=100&page=%d", pr.Number, page), nil, &files); err != nil {
			return false, err
		}
		for _, f := range files {
			data, ok := p.Files[f.Filename]
			if !ok || f.Status == "removed" {
				continue
			}
			// The exact lockfile commits to both the selected release and
			// the archive integrity. A manifest range alone proves neither.
			if f.Filename == "package-lock.json" && f.SHA == blobID(data) {
				return true, nil
			}
			if path.Base(f.Filename) != "go.mod" {
				continue
			}
			if f.SHA == blobID(data) {
				return true, nil
			}
			for line := range strings.SplitSeq(f.Patch, "\n") {
				if !strings.HasPrefix(line, "+") {
					continue
				}
				fields := strings.Fields(line[1:])
				if len(fields) > 0 && fields[0] == "require" {
					fields = fields[1:]
				}
				if len(fields) >= 2 && fields[0] == p.Package && strings.TrimPrefix(fields[1], "v") == strings.TrimPrefix(p.Fixed, "v") {
					return true, nil
				}
			}
		}
		if len(files) < 100 {
			return false, nil
		}
	}
	return false, ErrUnsupported
}

func (a *auth) beforeCreate(ctx context.Context, bot string, p Proposal) (Delivery, error) {
	open := 0
	for page := 1; page <= 100; page++ {
		var prs []pull
		if err := a.rest(ctx, "GET", fmt.Sprintf("/pulls?state=open&per_page=100&page=%d", page), nil, &prs); err != nil {
			return Delivery{}, err
		}
		for _, pr := range prs {
			if pr.User.Login == bot && (a.client.actions == nil || pr.owned(a.Repo, bot, pr.Head.Ref)) && pr.urgent() == (p.Priority == "now") {
				open++
			}
			match, err := a.equivalent(ctx, pr, p)
			if err != nil {
				return Delivery{}, err
			}
			if match {
				now, err := a.pull(ctx, pr.Number)
				if err != nil {
					return Delivery{}, err
				}
				if now.Head.SHA != pr.Head.SHA || now.State != "open" || now.Base.Ref != a.branch {
					return Delivery{}, ErrStale
				}
				return now.delivery("external-bot"), nil
			}
		}
		if len(prs) < 100 {
			if open >= p.OpenLimit {
				return Delivery{State: "deferred-limit"}, nil
			}
			return Delivery{}, nil
		}
	}
	return Delivery{}, ErrUnsupported
}

// Add only the scope label. Replacing the labels array would drop human labels.
func (a *auth) label(ctx context.Context, pr pull, scope string) error {
	name := "ciphermend: " + scope
	for _, label := range pr.Labels {
		if label.Name == name {
			return nil
		}
	}
	target := "/labels/" + url.PathEscape(name)
	if err := a.rest(ctx, "GET", target, nil, nil); status(err, 404) {
		if err := a.rest(ctx, "POST", "/labels", map[string]string{"name": name, "color": "365DA5"}, nil); err != nil && !status(err, 422) {
			return err
		}
	} else if err != nil {
		return err
	}
	return a.rest(ctx, "POST", fmt.Sprintf("/issues/%d/labels", pr.Number), map[string][]string{"labels": {name}}, nil)
}
