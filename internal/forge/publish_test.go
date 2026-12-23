package forge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const previousSHA = "6666666666666666666666666666666666666666"

func proposal() Proposal {
	return Proposal{
		Key: "record", Title: "Update dependency", Body: "Evidence and validation", Scope: "integration",
		ReleaseNotes: "Review compatibility and rollout.", BaseSHA: baseSHA, Package: "example.org/module", Fixed: "v1.2.3",
		Files: map[string][]byte{"go.mod": []byte("require example.org/module v1.2.3\n")},
		Ready: true, OpenLimit: 5,
	}
}

func existing() pull {
	p := proposal()
	pr := pull{Number: 4, Node: "PR-node", URL: "https://example.invalid/pr/4", Body: p.section(), State: "open", Draft: true}
	pr.User.Login, pr.User.Type = "crypto-check[bot]", "Bot"
	pr.Head.Ref, pr.Head.SHA, pr.Head.Repo.ID = p.branch(), headSHA, 9
	pr.Base.Ref, pr.Base.SHA, pr.Base.Repo.ID = "main", baseSHA, 9
	return pr
}

type github struct {
	t                                 *testing.T
	actions                           bool
	pr                                pull
	head                              string
	race, staleBase, leaseLost        bool
	checks                            []string
	created, written, pushed, labeled int
}

func (g *github) handle(w http.ResponseWriter, r *http.Request) {
	t := g.t
	t.Helper()
	send := func(value any) {
		if err := json.NewEncoder(w).Encode(value); err != nil {
			t.Fatal(err)
		}
	}
	read := func(value any) {
		if err := json.NewDecoder(r.Body).Decode(value); err != nil {
			t.Fatal(err)
		}
	}
	if r.Method != "GET" {
		g.written++
	}
	switch r.Method + " " + r.URL.Path {
	case "GET /pulls":
		q := r.URL.Query()
		if q.Get("state") == "all" && q.Get("head") != "demo:"+proposal().branch() {
			t.Error("missing stable head selector")
		}
		if g.pr.Number == 0 || q.Get("state") == "all" && g.pr.Head.Ref != proposal().branch() {
			send([]pull{})
		} else {
			send([]pull{g.pr})
		}
	case "GET /pulls/4":
		send(g.pr)
	case "GET /pulls/4/files":
		send([]map[string]string{{"filename": "go.mod", "patch": "@@ -1 +1 @@\n-require example.org/module v1.0.1\n+require example.org/module v1.2.3"}})
	case "GET /git/ref/heads/main":
		sha := baseSHA
		if g.staleBase {
			sha = humanSHA
		}
		fmt.Fprintf(w, `{"ref":"refs/heads/main","object":{"sha":%q}}`, sha)
	case "GET /git/ref/heads/" + proposal().branch():
		if g.head == "" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"ref":"refs/heads/%s","object":{"sha":%q}}`, proposal().branch(), g.head)
	case "GET /git/commits/" + baseSHA:
		send(commit{SHA: baseSHA, Tree: oid{baseTree}})
	case "GET /git/commits/" + headSHA:
		send(commit{SHA: headSHA, Tree: oid{headTree}, Parents: []oid{{baseSHA}}})
	case "GET /git/commits/" + previousSHA:
		send(commit{SHA: previousSHA, Tree: oid{baseTree}, Parents: []oid{{baseSHA}}})
	case "GET /commits/" + humanSHA:
		fmt.Fprintf(w, `{"sha":%q,"committer":{"login":"human","type":"User"}}`, humanSHA)
	case "GET /commits/" + headSHA:
		login, id := "crypto-check[bot]", 13
		if g.actions {
			login, id = "github-actions[bot]", 41898282
		}
		fmt.Fprintf(w, `{"sha":%q,"committer":{"login":%q,"id":%d,"type":"Bot"},"commit":{"message":%q,"verification":{"verified":true}},"parents":[{"sha":%q}]}`, headSHA, login, id, proposal().message(), baseSHA)
	case "GET /git/trees/" + baseTree:
		fmt.Fprintf(w, `{"sha":%q,"tree":[{"path":"go.mod","mode":"100644","type":"blob","sha":%q,"size":10}]}`, baseTree, humanSHA)
	case "POST /git/trees":
		var q struct {
			Base string `json:"base_tree"`
			Tree []struct{ Path, Content, Mode string }
		}
		read(&q)
		if q.Base != baseTree || len(q.Tree) != 1 || q.Tree[0].Path != "go.mod" || q.Tree[0].Mode != "100644" || q.Tree[0].Content != string(proposal().Files["go.mod"]) {
			t.Error("wrong tree construction")
		}
		send(oid{headTree})
	case "POST /git/commits":
		var q struct {
			Parents       []string
			Tree, Message string
		}
		read(&q)
		if len(q.Parents) != 1 || q.Parents[0] != baseSHA || q.Tree != headTree || q.Message != proposal().message() {
			t.Error("wrong commit binding")
		}
		send(commit{SHA: headSHA, Tree: oid{headTree}, Parents: []oid{{baseSHA}}})
	case "POST /graphql":
		var q struct {
			Query     string
			Variables struct {
				Input struct {
					RepositoryID, PullRequestID, ClientMutationID string
					RefUpdates                                    []struct {
						Name, BeforeOID, AfterOID string
						Force                     bool
					}
				}
			}
		}
		read(&q)
		in := q.Variables.Input
		if strings.Contains(q.Query, "updateRefs") {
			if in.RepositoryID != "repo-node" || len(in.RefUpdates) != 1 {
				t.Fatal("missing ref update binding")
			}
			ref := in.RefUpdates[0]
			if ref.Name != "refs/heads/"+proposal().branch() || ref.AfterOID != headSHA ||
				ref.Force != (g.head != "") || g.head == "" && ref.BeforeOID != absent || g.head != "" && ref.BeforeOID != g.head {
				t.Fatal("unconditional or wrong update")
			}
			if g.leaseLost {
				g.pr.Head.SHA, g.head = humanSHA, humanSHA
				fmt.Fprint(w, `{"errors":[{"message":"changed"}]}`)
				return
			}
			g.pushed++
			g.head, g.pr.Head.SHA = headSHA, headSHA
			fmt.Fprintf(w, `{"data":{"updateRefs":{"clientMutationId":%q}}}`, in.ClientMutationID)
			return
		}
		if in.PullRequestID != "PR-node" {
			t.Error("missing PR identity")
		}
		g.pr.Draft = strings.Contains(q.Query, "convertPullRequestToDraft")
		if g.pr.Draft && !g.actions && r.Header.Get("Scope") != `{"checks":"write","contents":"write","pull_requests":"write"}` {
			t.Error("convertPullRequestToDraft requires the scoped publication token")
		}
		if !g.pr.Draft {
			if !strings.Contains(q.Query, "markPullRequestReadyForReview") {
				t.Fatal("bad readiness mutation")
			}
			if g.race {
				g.pr.Head.SHA, g.head = humanSHA, humanSHA
			}
		}
		fmt.Fprintf(w, `{"data":{"change":{"pullRequest":{"id":"PR-node","isDraft":%t}}}}`, g.pr.Draft)
	case "POST /pulls":
		var q struct {
			Draft                   bool
			Head, Base, Body, Title string
		}
		read(&q)
		if !q.Draft || q.Head != proposal().branch() || q.Base != "main" || q.Body != proposal().section() || q.Title != "[integration] Update dependency" {
			t.Error("unsafe PR creation")
		}
		g.created++
		g.pr = existing()
		if g.actions {
			g.pr.User.Login, g.pr.User.ID = "github-actions[bot]", 41898282
		}
		send(g.pr)
	case "PATCH /pulls/4":
		var q struct{ Body string }
		read(&q)
		g.pr.Body = q.Body
		send(g.pr)
	case "GET /labels/ciphermend: integration":
		http.NotFound(w, r)
	case "POST /labels":
		fmt.Fprint(w, `{}`)
	case "POST /issues/4/labels":
		g.labeled++
		fmt.Fprint(w, `[]`)
	case "POST /check-runs", "PATCH /check-runs/87":
		var q struct {
			Name, Status, Conclusion string
			Head                     string `json:"head_sha"`
		}
		read(&q)
		if q.Name != validationCheck || q.Status != "completed" || (r.Method == "POST" && q.Head != headSHA) {
			t.Error("check must bind to original candidate")
		}
		g.checks = append(g.checks, q.Conclusion)
		appID := 7
		if g.actions {
			appID = 15368
		}
		fmt.Fprintf(w, `{"id":87,"app":{"id":%d},"name":%q,"status":"completed","head_sha":%q,"conclusion":%q}`, appID, q.Name, headSHA, q.Conclusion)
	default:
		t.Fatal("unexpected GitHub operation", r.Method, r.URL)
	}
}

func TestPublishAndReconcile(t *testing.T) {
	g := &github{t: t}
	r := repo(t, g.handle)
	ctx := t.Context()
	p := proposal()
	d, err := r.Publish(ctx, p)
	if err != nil || d.State != "ready-for-review" || d.Number != 4 || d.Head != headSHA || g.created != 1 || g.pushed != 1 || g.labeled != 1 || g.pr.Draft {
		t.Fatalf("publication: %+v %v", d, err)
	}
	// Simulate loss of the successful response before recording the first head.
	d, err = r.Publish(ctx, p)
	if err != nil || d.State != "ready-for-review" || g.created != 1 || g.pushed != 1 {
		t.Fatalf("replay: %+v %v", d, err)
	}
	g.pr.Body = "Human introduction\n" + g.pr.Body + "\nFollow-up"
	p.ExpectedHead, p.Ready, p.Body = d.Head, false, "New validation gap"
	d, err = r.Publish(ctx, p)
	if err != nil || d.State != "investigation-draft" || !g.pr.Draft || g.pr.Body != "Human introduction\n"+p.section()+"\nFollow-up" || g.pushed != 1 {
		t.Fatalf("regression: %+v %v %s", d, err, g.pr.Body)
	}
	p.Ready = true
	if _, err := r.Publish(ctx, p); err != nil || g.pr.Draft {
		t.Fatal("failed to promote", err)
	}
	if err := r.Invalidate(ctx, 4, headSHA); err != nil || !g.pr.Draft {
		t.Fatal("failed to invalidate", err)
	}
}

func TestForeignBotsAndDismissals(t *testing.T) {
	for _, tc := range []struct{ login, state string }{
		{"dependabot[bot]", "external-bot"}, {"renovate[bot]", "external-bot"}, {"closed", "closed"}, {"merged", "merged"}, {"human", "human-adopted"},
		{"disabled", "deferred-limit"},
	} {
		t.Run(tc.login, func(t *testing.T) {
			p := proposal()
			g := &github{t: t, pr: existing(), head: headSHA}
			switch tc.login {
			case "closed":
				g.pr.State = "closed"
			case "merged":
				g.pr.State = "closed"
				g.pr.MergedAt = "2026-03-01T04:00:00Z"
			case "human":
				g.pr.Head.SHA, g.head, p.ExpectedHead = humanSHA, humanSHA, headSHA
			case "disabled":
				g.pr = pull{}
				p.OpenLimit = 0
			default:
				g.pr.User.Login = tc.login
				g.pr.Head.Ref = "upgrades/modules"
			}
			r := repo(t, g.handle)
			d, err := r.Publish(t.Context(), p)
			if err != nil || d.State != tc.state || g.written != 0 {
				t.Fatalf("delivery %+v err %v writes %d", d, err, g.written)
			}
		})
	}
}

func TestNPMUpdateAlreadyOpen(t *testing.T) {
	p := proposal()
	p.Package = "crypto-js"
	p.Fixed = "4.2.0"
	p.Files = map[string][]byte{"package-lock.json": []byte("exact approved lockfile"), "package.json": []byte("shared range")}
	g := &github{t: t, pr: existing(), head: headSHA}
	g.pr.User.Login = "dependabot[bot]"
	g.pr.Head.Ref = "dependabot/npm_and_yarn/crypto-js"
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/pulls/4/files" {
			fmt.Fprintf(w, `[{"filename":"package-lock.json","sha":%q,"status":"modified"}]`, blobID(p.Files["package-lock.json"]))
			return
		}
		g.handle(w, req)
	})
	d, err := r.Publish(t.Context(), p)
	if err != nil || d.State != "external-bot" || g.written != 0 {
		t.Fatalf("unexpected delivery: %+v %v", d, err)
	}
}

func TestPromotionRace(t *testing.T) {
	g := &github{t: t, race: true}
	r := repo(t, g.handle)
	_, err := r.Publish(t.Context(), proposal())
	if !errors.Is(err, ErrStale) || !g.pr.Draft || strings.Join(g.checks, ",") != "success,cancelled" || g.pr.Head.SHA != humanSHA {
		t.Fatalf("failed to compensate: err %v draft %t checks %v", err, g.pr.Draft, g.checks)
	}
}

func TestBaseAndLeaseFences(t *testing.T) {
	g := &github{t: t, staleBase: true}
	r := repo(t, g.handle)
	if _, err := r.Publish(t.Context(), proposal()); !errors.Is(err, ErrStale) || g.written != 0 {
		t.Fatal("published with stale base", err)
	}
	g.staleBase = false
	g.pr = existing()
	g.pr.Head.SHA, g.head = previousSHA, previousSHA
	g.leaseLost = true
	p := proposal()
	p.ExpectedHead = g.head
	if _, err := r.Publish(t.Context(), p); err == nil || g.pushed != 0 || g.created != 0 || g.head != humanSHA {
		t.Fatal("ignored failed lease", err)
	}
}

func TestRegenerateWithMatchingLease(t *testing.T) {
	g := &github{t: t, pr: existing(), head: previousSHA}
	g.pr.Head.SHA = previousSHA
	p := proposal()
	p.ExpectedHead = previousSHA
	r := repo(t, g.handle)
	d, err := r.Publish(t.Context(), p)
	if err != nil || d.Head != headSHA || g.pushed != 1 || g.created != 0 || g.pr.Draft {
		t.Fatal("branch was not safely regenerated", d, err)
	}
}

func TestCorePublicationRequiresIndependentEvidence(t *testing.T) {
	p := proposal()
	p.Scope = "core-library"
	// No client is configured. A rejected proposal must never request a token.
	if _, err := new(Repo).Publish(t.Context(), p); err == nil {
		t.Fatal("promoted an unapproved core patch")
	}
	p.Ready = false
	if err := p.validate(); err != nil {
		t.Fatal("blocked an unapproved investigation draft", err)
	}
	p.Ready, p.CoreApproved = true, true
	if err := p.validate(); err != nil {
		t.Fatal("blocked an independently approved core patch", err)
	}
}

func TestPublicationFileLimit(t *testing.T) {
	p := proposal()
	for i := 1; i < 20; i++ {
		p.Files[fmt.Sprintf("src/file%d.go", i)] = []byte("package example")
	}
	if err := p.validate(); err != nil {
		t.Fatalf("expected 20 files to be accepted: %v", err)
	}
	p.Files["extra.go"] = []byte("package example")
	if p.validate() == nil {
		t.Fatal("accepted 21 files")
	}
}

func TestRejectProtectedOrEmptyDiff(t *testing.T) {
	for _, file := range []string{
		"", "../outside", ".git/HEAD", ".github/workflows/run.yml", configPath, ".GitHub/actions/action.yaml", "x/.gitattributes",
		"src/.GitModules", "lib/.github/actions/foo", ".circleci/config.yml", ".GitLab-ci.yml", ".buildkite/hooks/check",
		"azure-pipelines.yaml", "ci/pipeline.yml", "Jenkinsfile", "docs/CODEOWNERS", "CodeOwners", "lib/OWNERS",
		"Makefile", "lib/GNUmakefile", "tools/Makefile.inc", "docker/Dockerfile.prod", "lib/build.gradle.kts",
		"rust/build.rs", "scripts/build.js", "scripts/publish.sh", "tool/PREBUILD.PS1", "subdir/CMakeLists.txt",
	} {
		p := proposal()
		p.Ready = false
		p.Files = map[string][]byte{file: []byte("x")}
		if p.validate() == nil {
			t.Errorf("accepted %q", file)
		}
	}
	p := proposal()
	for _, file := range []string{"src/builders.go", "docs/ownership.md", "package.json", "package-lock.json", "ci_test.go"} {
		p.Files[file] = []byte("x")
	}
	if err := p.validate(); err != nil {
		t.Fatal("blocked unrelated paths", err)
	}
	p.Files = nil
	if p.validate() == nil {
		t.Error("empty proposal")
	}
}
