package controller

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

type commandRepo struct {
	*testRemote
	allowed bool
	closed  int
}

func (r *commandRepo) CanCommand(_ context.Context, user string, n int, head string) (bool, error) {
	return r.allowed && user == "octo" && n == 35 && head == strings.Repeat("e", 40), nil
}
func (r *commandRepo) CloseObsolete(_ context.Context, n int, head, base string) error {
	if n == 35 && head == strings.Repeat("e", 40) && base == r.head {
		r.closed++
	}
	return nil
}
func TestOwnerCommands(t *testing.T) {
	s, r, _ := setupReview(t)
	remote := &commandRepo{testRemote: r}
	s.Remote = func(context.Context, Grant) (Remote, error) { return remote, nil }
	persistReleaseReview(t, s, s.Grants[1])
	key := r.published[0].Key
	state := func() State {
		st, e := s.load(1)
		if e != nil {
			t.Fatal(e)
		}
		return st
	}
	id := state().Records[key].FindingID
	send := func(command string, n int64, issue int, actor string) {
		user := map[string]string{"login": "octo", "type": actor}
		body, _ := json.Marshal(map[string]any{"action": "created", "repository": map[string]int{"id": 1}, "installation": map[string]int{"id": 2}, "sender": user, "comment": map[string]any{"body": command, "id": n, "user": user}, "issue": map[string]any{"number": issue, "pull_request": map[string]string{}}})
		req := httptest.NewRequest("POST", "/v1/github/webhooks", strings.NewReader(string(body)))
		mac := hmac.New(sha256.New, s.Secret)
		mac.Write(body)
		req.Header.Set("X-Hub-Signature-256", fmt.Sprintf("sha256=%x", mac.Sum(nil)))
		req.Header.Set("X-GitHub-Event", "issue_comment")
		req.Header.Set("X-GitHub-Delivery", fmt.Sprint(n))
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != 202 {
			t.Fatalf("http %d %s", w.Code, w.Body)
		}
	}
	send("@ciphermend ignore", 1, 35, "User")
	remote.allowed = true
	send("@ciphermend ignore", 2, 35, "Bot")
	send("@ciphermend ignore", 3, 99, "User")
	send("@ciphermend ignore\nplease", 4, 35, "User")
	if len(state().Suppressions) > 0 {
		t.Fatal("unauthorized command")
	}
	send("@ciphermend ignore", 5, 35, "User")
	prior := state()
	if prior.Suppressions[id].FindingID != id {
		t.Fatal("ignore not recorded")
	}
	send("@ciphermend ignore", 5, 35, "User")
	if state().Fence != prior.Fence {
		t.Fatal("replayed comment")
	}
	persistReleaseReview(t, s, s.Grants[1])
	if state().Records[key].State != "suppressed" || len(r.published) != 2 {
		t.Fatal("ignore did not survive")
	}
	send("@ciphermend unignore", 6, 35, "User")
	if len(state().Suppressions) > 0 {
		t.Fatal("unignore failed")
	}
	for i, cmd := range []string{"review", "rebase", "recreate"} {
		initial := state()
		send("@ciphermend "+cmd, int64(7+i), 35, "User")
		if state().Fence <= initial.Fence || state().Records[key].Recreate != (cmd == "recreate") {
			t.Fatal(cmd)
		}
	}
	g := s.Grants[1]
	g.recipes = nil
	persistReleaseReview(t, s, g)
	persistReleaseReview(t, s, g)
	if remote.closed != 1 {
		t.Fatal("obsolete work was not closed exactly once", remote.closed)
	}
}

func TestPublishContentLimits(t *testing.T) {
	root := t.TempDir()
	body := strings.Repeat("line\n", 800)
	files := map[string][]byte{"main.go": []byte(body)}
	if err := checkPublication(root, files, "", ""); err != nil {
		t.Fatal(err)
	}
	files["main.go"] = []byte(body + "extra")
	if checkPublication(root, files, "", "") == nil {
		t.Fatal("oversized diff")
	}
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	if err := checkPublication(root, files, "", ""); err != nil {
		t.Fatal("small diff rejected", err)
	}
	for _, secret := range []string{"-----BEGIN RSA PRIVATE KEY-----", "github_pat_" + strings.Repeat("a", 55), "ghp_" + strings.Repeat("b", 36)} {
		if checkPublication(root, files, secret, "") == nil || checkPublication(root, files, "", secret) == nil || checkPublication(root, map[string][]byte{"new.go": []byte(secret)}, "", "") == nil {
			t.Fatal("secret marker accepted")
		}
	}

}

type replayRepo struct {
	*jsRemote
	opened map[string]forge.Delivery
	closed map[int]bool
}

func (r *replayRepo) Publish(_ context.Context, p forge.Proposal) (forge.Delivery, error) {
	d, exists := r.opened[p.Key]
	if exists && p.ExpectedHead != d.Head || !exists && p.ExpectedHead != "" {
		return forge.Delivery{}, forge.ErrStale
	}
	if !exists {
		d = forge.Delivery{Number: len(r.opened) + 1, Head: strings.Repeat("e", 40)}
	}
	d.State = "investigation-draft"
	if p.Ready {
		d.State = "ready-for-review"
	}
	r.opened[p.Key] = d
	return d, nil
}
func (r *replayRepo) CloseObsolete(_ context.Context, n int, head, base string) error {
	if base != r.head || head != strings.Repeat("e", 40) || r.closed[n] {
		return forge.ErrStale
	}
	r.closed[n] = true
	return nil
}
func TestSevenApplicationRepairsReplay(t *testing.T) {
	s, r, st := setupReview(t)
	g := s.Grants[1]
	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS("../../examples/interop")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".github/ciphermend.yml"), []byte("version: 1\nupdates:\n  - directory: /\n    policy: nist\n    schedule: {interval: weekly}\n    open-pull-requests-limit: 7\n"), 0600); err != nil {
		t.Fatal(err)
	}
	g.recipes = nil
	for i := range 7 {
		name := fmt.Sprintf("Call%d", i)
		src := "package interop\nfunc " + name + "() int{return 1}"
		if err := os.WriteFile(filepath.Join(root, name+".go"), []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
		g.recipes = append(g.recipes, repair.Recipe{ID: name, Scope: "integration", Mechanism: "usage-repair", Path: name + ".go", SHA: repair.Hash([]byte(src)), Title: "Fixture " + name, Replacement: strings.Replace(src, "return 1", "return 2", 1), Regression: "Test" + name, TestPath: name + "_test.go", Test: "package interop\nimport \"testing\"\nfunc Test" + name + "(t *testing.T){if " + name + "()!=2 {t.Fail()}}", Basis: "Fixture contract", Recovery: "Revert", Compatibility: "Local use only"})
	}
	remote := &replayRepo{&jsRemote{r, root}, map[string]forge.Delivery{}, map[int]bool{}}
	s.Remote = func(context.Context, Grant) (Remote, error) { return remote, nil }
	for range 2 {
		if err := s.review(t.Context(), g, &st); err != nil {
			t.Fatal(err)
		}
		if len(remote.opened) != 7 || len(st.Records) != 7 {
			t.Fatalf("got %d proposals", len(remote.opened))
		}
		for _, d := range remote.opened {
			if d.State != "ready-for-review" {
				t.Fatal(d)
			}
		}
	}
	if err := os.Remove(filepath.Join(root, "Call1.go")); err != nil {
		t.Fatal(err)
	}
	remote.snapshot = strings.Repeat("f", 40)
	remote.head = remote.snapshot
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Records) != 6 || len(remote.closed) != 1 {
		t.Fatal("obsolete proposal retained")
	}
}
