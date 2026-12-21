package forge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestInterruptedWebFlowPublication(t *testing.T) {
	const (
		recorded    = "7777777777777777777777777777777777777777"
		priorBase   = "8888888888888888888888888888888888888888"
		priorTree   = "9999999999999999999999999999999999999999"
		priorRepair = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	)
	// A previously recorded bot head was force-updated before the controller
	// could save the new head. The current base may since have advanced again.
	for _, tc := range []struct {
		name     string
		advanced bool
		reject   bool
	}{
		{"same base", false, false},
		{"advanced base", true, false},
		{"wrong tree", false, true},
		{"current tree on previous base", true, true},
		{"other actor", false, true},
		{"non-bot actor", false, true},
		{"wrong before", false, true},
		{"wrong after", false, true},
		{"missing history", false, true},
		{"unverified", false, true},
		{"other author", false, true},
		{"no recorded head", false, true},
		{"already ready", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := proposal()
			p.ExpectedHead = recorded
			g := &github{t: t, pr: existing(), head: headSHA}
			parent, tree := baseSHA, headTree
			if tc.advanced {
				g.head, g.pr.Head.SHA = previousSHA, previousSHA
				parent, tree = priorBase, priorRepair
			}
			interrupted := g.head
			actor, kind, author := "crypto-check", "Bot", g.pr.User.Login
			before, after := recorded, interrupted
			switch tc.name {
			case "wrong tree":
				tree = humanSHA
			case "current tree on previous base":
				tree = headTree
			case "other actor":
				actor = "other-app"
			case "non-bot actor":
				kind = "User"
			case "wrong before":
				before = humanSHA
			case "wrong after":
				after = humanSHA
			case "other author":
				author = "another[bot]"
			case "no recorded head":
				p.ExpectedHead = ""
			case "already ready":
				g.pr.Draft = false
			}
			history, rebuilding, rebuilt := false, false, false
			r := repo(t, func(w http.ResponseWriter, req *http.Request) {
				switch req.Method + " " + req.URL.Path {
				case "GET /commits/" + interrupted:
					fmt.Fprintf(w, `{"sha":%q,"author":{"login":%q,"type":"Bot"},"committer":{"login":"web-flow","type":"User"},"commit":{"message":%q,"verification":{"verified":%t}},"parents":[{"sha":%q}]}`, interrupted, author, p.message(), tc.name != "unverified", parent)
					return
				case "POST /graphql":
					if history {
						break // Delegate publication mutations to the normal GitHub mock.
					}
					history = true
					var q struct {
						Query     string
						Variables struct{ Input string }
					}
					if json.NewDecoder(req.Body).Decode(&q) != nil || q.Variables.Input != g.pr.Node || !strings.Contains(q.Query, "HEAD_REF_FORCE_PUSHED_EVENT") || !strings.Contains(q.Query, "last: 1") {
						t.Fatal("expected the latest force-push event on this PR")
					}
					event := fmt.Sprintf(`{"actor":{"login":%q,"__typename":%q},"beforeCommit":{"oid":%q},"afterCommit":{"oid":%q}}`, actor, kind, before, after)
					if tc.name == "missing history" {
						event = ""
					}
					fmt.Fprintf(w, `{"data":{"node":{"timelineItems":{"nodes":[%s]}}}}`, event)
					return
				case "GET /git/commits/" + interrupted:
					json.NewEncoder(w).Encode(commit{SHA: interrupted, Tree: oid{tree}, Parents: []oid{{parent}}})
					return
				case "GET /git/commits/" + priorBase:
					json.NewEncoder(w).Encode(commit{SHA: priorBase, Tree: oid{priorTree}})
					return
				case "GET /git/trees/" + priorTree:
					rebuilding = true
					fmt.Fprintf(w, `{"sha":%q,"tree":[{"path":"go.mod","mode":"100644","type":"blob","sha":%q,"size":10}]}`, priorTree, humanSHA)
					return
				case "POST /git/trees":
					if !rebuilding {
						break
					}
					var q struct {
						Base string `json:"base_tree"`
						Tree []struct{ Path, Content string }
					}
					if json.NewDecoder(req.Body).Decode(&q) != nil || q.Base != priorTree || len(q.Tree) != 1 || q.Tree[0].Path != "go.mod" || q.Tree[0].Content != string(p.Files["go.mod"]) {
						t.Fatal("did not reconstruct the original candidate against its own parent")
					}
					rebuilt, rebuilding = true, false
					json.NewEncoder(w).Encode(oid{priorRepair})
					return
				}
				g.handle(w, req)
			})
			d, err := r.Publish(t.Context(), p)
			if err != nil || rebuilt != tc.advanced || g.created != 0 {
				t.Fatalf("delivery %+v, error %v, prior tree reconstructed %t, created %d", d, err, rebuilt, g.created)
			}
			if tc.reject {
				if d.State != "human-adopted" || g.pushed != 0 || g.head != interrupted || len(g.checks) != 0 || g.labeled != 0 {
					t.Fatalf("untrusted head was used: %+v, pushes %d, checks %v", d, g.pushed, g.checks)
				}
				return
			}
			wantPushes := 0
			if tc.advanced {
				wantPushes = 1
			}
			if !history || d.State != "ready-for-review" || d.Head != headSHA || d.Number != 4 || g.pushed != wantPushes || g.pr.Draft {
				t.Fatalf("recovery %+v history %t pushes %d draft %t", d, history, g.pushed, g.pr.Draft)
			}
		})
	}
}

func TestReadAfterPublication(t *testing.T) {
	g := &github{t: t, pr: existing(), head: previousSHA}
	g.pr.Head.SHA = previousSHA
	p := proposal()
	p.ExpectedHead = previousSHA
	refLag, pullLag := true, true
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if g.pushed > 0 {
			switch req.URL.Path {
			case "/git/ref/heads/" + p.branch():
				if refLag {
					refLag = false
					fmt.Fprintf(w, `{"ref":"refs/heads/%s","object":{"sha":%q}}`, p.branch(), previousSHA)
					return
				}
			case "/pulls/4":
				if pullLag {
					pullLag = false
					stale := g.pr
					stale.Head.SHA = previousSHA
					json.NewEncoder(w).Encode(stale)
					return
				}
			}
		}
		g.handle(w, req)
	})
	d, err := r.Publish(t.Context(), p)
	if err != nil || refLag || pullLag || d.State != "ready-for-review" || d.Head != headSHA || g.pushed != 1 {
		t.Fatalf("read lag: %+v error %v pushes %d", d, err, g.pushed)
	}
	if !errors.Is(waitForGitHub(t.Context(), 5), ErrStale) {
		t.Fatal("retry budget must be bounded")
	}
}
