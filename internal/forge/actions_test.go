package forge

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const (
	jobToken        = "ghs_15368_header.body.sig"
	actionsScope    = `{"total_count":1,"repositories":[{"id":9,"full_name":"demo/sample"}]}`
	actionsMetadata = `{"id":9,"node_id":"repo-node","default_branch":"main","full_name":"demo/sample","private":true,"visibility":"private"}`
)

func actionsClient(t *testing.T, handle http.HandlerFunc) *Client {
	t.Helper()
	c, err := NewActions(jobToken, 9, "demo/sample")
	if err != nil {
		t.Fatal(err)
	}
	c.http.Transport = mockTransport(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Scheme != "https" || r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer "+jobToken {
			t.Fatal("wrong token or destination")
		}
		handle(w, r)
	})
	return c
}

func actionsRepo(t *testing.T, handle http.HandlerFunc) *Repo {
	t.Helper()
	c := actionsClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.RequestURI() {
		case "GET /installation/repositories?per_page=2":
			fmt.Fprint(w, actionsScope)
		case "GET /repos/demo/sample":
			fmt.Fprint(w, actionsMetadata)
		default:
			if r.URL.Path != "/graphql" && !strings.HasPrefix(r.URL.Path, "/repos/demo/sample/") {
				t.Fatalf("unexpected URL %s", r.URL.Path)
			}
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/repos/demo/sample")
			handle(w, r)
		}
	})
	r, err := c.Installation(t.Context(), 9, 9, "demo/sample")
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestActionsInstallationScope(t *testing.T) {
	for _, token := range []string{"", "ghp_personal", "ghs_", jobToken + " ", jobToken + "\r\n"} {
		if _, err := NewActions(token, 9, "demo/sample"); err == nil || token != "" && strings.Contains(err.Error(), token) {
			t.Fatal("accepted or disclosed invalid token")
		}
	}
	for _, name := range []string{"demo", "demo/..", "../sample", "demo/s?other", "demo/sample/other"} {
		if _, err := NewActions(jobToken, 9, name); err == nil {
			t.Error("accepted invalid repository name", name)
		}
	}
	if _, err := NewActions("ghs_legacy", 9, "demo/sample"); err != nil {
		t.Fatal(err)
	}
	c := actionsClient(t, func(_ http.ResponseWriter, _ *http.Request) { t.Fatal("unbound request") })
	for _, v := range []struct {
		installation, id int64
		name             string
	}{{8, 9, "demo/sample"}, {9, 8, "demo/sample"}, {9, 9, "demo/other"}} {
		if _, err := c.Installation(t.Context(), v.installation, v.id, v.name); !errors.Is(err, ErrStale) {
			t.Fatal("accepted foreign binding", err)
		}
	}
	for _, scope := range []string{
		`{}`,
		strings.Replace(actionsScope, "9", "8", 1),
		strings.Replace(actionsScope, "demo/sample", "other/sample", 1),
		strings.Replace(actionsScope, "count\":1", "count\":2", 1),
	} {
		c := actionsClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/installation/repositories" {
				t.Fatal("trusted metadata alone")
			}
			fmt.Fprint(w, scope)
		})
		if _, err := c.Installation(t.Context(), 9, 9, "demo/sample"); !errors.Is(err, ErrStale) {
			t.Fatal("accepted wrong token scope", err)
		}
	}
}

func TestActionsRejectRedirectsAndUnsupportedPermissions(t *testing.T) {
	c := actionsClient(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.invalid/steal", http.StatusFound)
	})
	if _, err := c.Installation(t.Context(), 9, 9, "demo/sample"); !status(err, 302) {
		t.Fatal("followed or accepted redirect", err)
	}
	r := actionsRepo(t, func(_ http.ResponseWriter, _ *http.Request) { t.Fatal("unexpected request") })
	for _, p := range []map[string]string{
		nil, {"metadata": "write"}, {"contents": "admin"}, {"contents": "read", "repository_advisories": "read"}, {"checks": "admin"},
	} {
		if _, err := r.authorize(t.Context(), p); !errors.Is(err, ErrUnsupported) {
			t.Error("accepted scope", p)
		}
	}
	if _, err := r.Dispatch(t.Context(), "run.yml", "main", nil); !errors.Is(err, ErrUnsupported) {
		t.Fatal("dispatched another workflow", err)
	}
}

func TestActionsPublicationAndReplay(t *testing.T) {
	g := &github{t: t, actions: true}
	r := actionsRepo(t, g.handle)
	p := proposal()
	p.PrivateOnly = true
	for range 2 {
		d, err := r.Publish(t.Context(), p)
		if err != nil || d.State != "ready-for-review" || d.Number != 4 || d.Head != headSHA || g.pr.Draft || g.created != 1 || g.pushed != 1 {
			t.Fatalf("publication: %+v %v", d, err)
		}
	}
	if err := r.Invalidate(t.Context(), 4, headSHA); err != nil || !g.pr.Draft {
		t.Fatal("did not withdraw readiness", err)
	}
}

func TestActionsPublicationDoesNotAdoptForeignWork(t *testing.T) {
	p := proposal()
	p.ExpectedHead = headSHA
	for _, change := range []func(*pull){
		func(pr *pull) { pr.User.ID++ },
		func(pr *pull) { pr.User.Login = "another[bot]" },
		func(pr *pull) { pr.User.Type = "User" },
		func(pr *pull) { pr.Body = "another workflow" },
		func(pr *pull) { pr.Head.Repo.ID++ },
	} {
		g := &github{t: t, actions: true, head: headSHA, pr: existing()}
		g.pr.User.ID, g.pr.User.Login = 41898282, "github-actions[bot]"
		change(&g.pr)
		r := actionsRepo(t, g.handle)
		d, err := r.Publish(t.Context(), p)
		if err != nil || d.State != "human-adopted" || g.written != 0 {
			t.Fatal("adopted unauthorized PR", d.State, err)
		}
		if err := r.Invalidate(t.Context(), 4, headSHA); !errors.Is(err, ErrStale) || g.written != 0 {
			t.Fatal("modified unauthorized PR", err)
		}
	}
}

func TestActionsLimitIgnoresOtherWorkflows(t *testing.T) {
	g := &github{t: t, actions: true, pr: existing()}
	g.pr.User.ID, g.pr.User.Login = 41898282, "github-actions[bot]"
	r := actionsRepo(t, g.handle)
	a, err := r.authorizePublication(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	p := proposal()
	p.OpenLimit = 1
	d, err := a.beforeCreate(t.Context(), actionsBot, p)
	if err != nil || d.State != "deferred-limit" {
		t.Fatal(d.State, err)
	}
	g.pr.Head.Ref = "other-bot/updates"
	d, err = a.beforeCreate(t.Context(), actionsBot, p)
	if err != nil || d.State != "" {
		t.Fatal("unrelated automation counted", d.State, err)
	}
}
