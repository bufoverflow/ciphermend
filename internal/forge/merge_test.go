package forge

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

const mergeSHA = "7777777777777777777777777777777777777777"

type mergeFixture struct {
	pr             pull
	tested, result commit
	tip, failPath  string
	status         int
}

func mergedFixture() mergeFixture {
	pr := existing()
	pr.State, pr.Merged, pr.Draft = "closed", true, false
	pr.MergeSHA, pr.MergedAt = mergeSHA, "2026-01-02T03:04:05Z"
	return mergeFixture{
		pr: pr, tip: mergeSHA,
		tested: commit{SHA: headSHA, Tree: oid{headTree}, Parents: []oid{{baseSHA}}},
		result: commit{SHA: mergeSHA, Tree: oid{headTree}, Parents: []oid{{baseSHA}, {headSHA}}},
	}
}

func (m *mergeFixture) repo(t *testing.T) *Repo {
	return repo(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.Header.Get("Scope") != `{"contents":"read","pull_requests":"read"}` {
			t.Fatalf("unexpected %s %s with %s", r.Method, r.URL, r.Header.Get("Scope"))
		}
		if r.URL.Path == m.failPath {
			http.Error(w, "private error details", m.status)
			return
		}
		switch r.URL.RequestURI() {
		case "/pulls/4":
			json.NewEncoder(w).Encode(m.pr)
		case "/git/commits/" + mergeSHA:
			json.NewEncoder(w).Encode(m.result)
		case "/git/commits/" + headSHA:
			json.NewEncoder(w).Encode(m.tested)
		case "/git/ref/heads/main":
			fmt.Fprintf(w, `{"ref":"refs/heads/main","object":{"sha":%q}}`, m.tip)
		default:
			t.Error("unexpected GitHub operation", r.URL)
		}
	})
}

func TestMergedRepairVerifiesSquashAndMerge(t *testing.T) {
	m := mergedFixture()
	r := m.repo(t)
	for _, tc := range []struct {
		name   string
		change func(*mergeFixture)
	}{
		{"merge", func(*mergeFixture) {}},
		{"squash", func(m *mergeFixture) { m.result.Parents = m.result.Parents[:1] }},
		{"base ref advanced to merge", func(m *mergeFixture) { m.pr.Base.SHA = mergeSHA }},
		{"maintainer notes around markers", func(m *mergeFixture) { m.pr.Body = "Hello\n" + m.pr.Body + "\nThanks" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m = mergedFixture()
			tc.change(&m)
			for range 2 {
				ok, err := r.MergedRepair(t.Context(), 4, proposal().Key, headSHA, baseSHA, mergeSHA)
				if err != nil || !ok {
					t.Fatal(ok, err)
				}
			}
		})
	}
}

func TestMergedRepairRejectsUnverifiedEvents(t *testing.T) {
	m := mergedFixture()
	r := m.repo(t)
	for _, tc := range []struct {
		name   string
		change func(*mergeFixture)
	}{
		{"still open", func(m *mergeFixture) { m.pr.State = "open" }},
		{"draft", func(m *mergeFixture) { m.pr.Draft = true }},
		{"unmerged closure", func(m *mergeFixture) { m.pr.Merged = false }},
		{"missing timestamp", func(m *mergeFixture) { m.pr.MergedAt = "" }},
		{"invalid timestamp", func(m *mergeFixture) { m.pr.MergedAt = "not a date" }},
		{"wrong merge", func(m *mergeFixture) { m.pr.MergeSHA = humanSHA }},
		{"wrong actor", func(m *mergeFixture) { m.pr.User.Login = "other[bot]" }},
		{"user", func(m *mergeFixture) { m.pr.User.Type = "User" }},
		{"missing marker", func(m *mergeFixture) { m.pr.Body = "" }},
		{"duplicate marker", func(m *mergeFixture) { m.pr.Body += end }},
		{"other branch", func(m *mergeFixture) { m.pr.Head.Ref = (Proposal{Key: "other"}).branch() }},
		{"changed head", func(m *mergeFixture) { m.pr.Head.SHA = humanSHA }},
		{"fork", func(m *mergeFixture) { m.pr.Head.Repo.ID++ }},
		{"other base repo", func(m *mergeFixture) { m.pr.Base.Repo.ID++ }},
		{"non-default branch", func(m *mergeFixture) { m.pr.Base.Ref = "test" }},
		{"other base", func(m *mergeFixture) { m.pr.Base.SHA = humanSHA }},
		{"new tip", func(m *mergeFixture) { m.tip = humanSHA }},
		{"no parents", func(m *mergeFixture) { m.result.Parents = nil }},
		{"other base parent", func(m *mergeFixture) { m.result.Parents[0].SHA = humanSHA }},
		{"other second parent", func(m *mergeFixture) { m.result.Parents[1].SHA = humanSHA }},
		{"extra parent", func(m *mergeFixture) { m.result.Parents = append(m.result.Parents, oid{humanSHA}) }},
		{"modified merge tree", func(m *mergeFixture) { m.result.Tree.SHA = baseTree }},
		{"modified squash tree", func(m *mergeFixture) { m.result.Parents = m.result.Parents[:1]; m.result.Tree.SHA = baseTree }},
		{"unrelated head", func(m *mergeFixture) { m.tested.Parents[0].SHA = humanSHA }},
		{"multiple head parents", func(m *mergeFixture) { m.tested.Parents = append(m.tested.Parents, oid{humanSHA}) }},
		{"absent tree", func(m *mergeFixture) { m.tested.Tree.SHA = absent; m.result.Tree.SHA = absent }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m = mergedFixture()
			tc.change(&m)
			if ok, err := r.MergedRepair(t.Context(), 4, proposal().Key, headSHA, baseSHA, mergeSHA); ok || err != nil {
				t.Fatal(ok, err)
			}
		})
	}
}

func TestMergedRepairReadErrors(t *testing.T) {
	m := mergedFixture()
	r := m.repo(t)
	for _, target := range []string{"/pulls/4", "/git/commits/" + mergeSHA, "/git/commits/" + headSHA, "/git/ref/heads/main"} {
		for _, status := range []int{404, 403, 500} {
			m.failPath, m.status = target, status
			ok, err := r.MergedRepair(t.Context(), 4, proposal().Key, headSHA, baseSHA, mergeSHA)
			if ok || (err == nil) != (status == 404) || (err != nil && strings.Contains(err.Error(), "private error details")) {
				t.Fatal(target, status, ok, err)
			}
		}
	}
	m = mergedFixture()
	m.result.SHA = humanSHA
	if ok, err := r.MergedRepair(t.Context(), 4, proposal().Key, headSHA, baseSHA, mergeSHA); ok || err == nil {
		t.Fatal(ok, err)
	}
}

func TestMergedRepairRejectsInvalidInputsBeforeAuthorization(t *testing.T) {
	for _, tc := range []struct {
		number                 int
		key, head, base, merge string
	}{
		{0, "record", headSHA, baseSHA, mergeSHA},
		{4, " ", headSHA, baseSHA, mergeSHA},
		{4, "record", absent, baseSHA, mergeSHA},
		{4, "record", headSHA, "../main", mergeSHA},
		{4, "record", headSHA, baseSHA, ""},
		{4, "record", headSHA, headSHA, mergeSHA},
		{4, "record", headSHA, baseSHA, headSHA},
		{4, "record", headSHA, baseSHA, baseSHA},
	} {
		if ok, err := new(Repo).MergedRepair(t.Context(), tc.number, tc.key, tc.head, tc.base, tc.merge); ok || err != nil {
			t.Fatal(tc, ok, err)
		}
	}
}
