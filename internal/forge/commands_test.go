package forge

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestCommandPermissionAndLease(t *testing.T) {
	g := &github{t: t}
	var login, kind, access string
	var statusCode int
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "GET" || req.Header.Get("Scope") != `{"contents":"read","metadata":"read","pull_requests":"read"}` {
			t.Fatal("command authorization must be read-only")
		}
		if req.URL.Path == "/collaborators/Alice/permission" {
			if statusCode != 0 {
				w.WriteHeader(statusCode)
				return
			}
			fmt.Fprintf(w, `{"permission":%q,"role_name":"admin","user":{"login":%q,"type":%q}}`, access, login, kind)
			return
		}
		g.handle(w, req)
	})
	for _, tc := range []struct {
		name string
		want bool
	}{
		{"write", true}, {"admin", true}, {"maintain", true}, {"closed", true},
		{"read", false}, {"none", false}, {"triage", false}, {"missing", false},
		{"actor", false}, {"bot", false}, {"merged", false}, {"fork", false},
		{"branch", false}, {"edited", false}, {"duplicate", false}, {"marker", false},
		{"head", false}, {"ref", false}, {"deleted", false}, {"different app", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g.pr, g.head = existing(), headSHA
			login, kind, access, statusCode = "alice", "User", "write", 0
			switch tc.name {
			case "closed":
				g.pr.State = "closed"
			case "missing":
				statusCode = 404
			case "actor":
				login = "someone-else"
			case "bot":
				kind = "Bot"
			case "merged":
				g.pr.MergedAt, g.pr.State = "2026-12-19T00:00:00Z", "closed"
			case "fork":
				g.pr.Head.Repo.ID++
			case "branch":
				g.pr.Head.Ref = "ciphermend/fake"
			case "edited":
				g.pr.Body = "maintainer took over"
			case "duplicate":
				g.pr.Body += begin
			case "marker":
				g.pr.Body = end + begin
			case "head":
				g.pr.Head.SHA = humanSHA
			case "ref":
				g.head = humanSHA
			case "deleted":
				g.head = ""
			case "different app":
				g.pr.User.Login = "another[bot]"
			default:
				access = tc.name
			}
			got, err := r.CanCommand(t.Context(), "Alice", 4, headSHA)
			if err != nil || got != tc.want {
				t.Fatalf("authorization %t %v", got, err)
			}
		})
	}
	statusCode = 503
	if ok, err := r.CanCommand(t.Context(), "Alice", 4, headSHA); err == nil || ok {
		t.Fatal("failed authorization check did not fail closed")
	}
	for _, invalid := range []string{"", "../Alice", "bob[bot]", ".", "a?b"} {
		if ok, err := new(Repo).CanCommand(t.Context(), invalid, 4, headSHA); ok || err != nil {
			t.Fatal("invalid username accepted")
		}
	}
}

func TestCloseAndRecreate(t *testing.T) {
	g := &github{t: t, pr: existing(), head: headSHA}
	g.pr.Body = "Maintainer note\n" + g.pr.Body + "\nFollow up"
	g.pr.Title = proposal().title()
	g.pr.Draft = false
	updates := 0
	unexpectedReady := false
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method == "PATCH" && req.URL.Path == "/pulls/4" {
			var patch map[string]string
			if err := json.NewDecoder(req.Body).Decode(&patch); err != nil {
				t.Fatal(err)
			}
			if patch["state"] == "closed" && !g.pr.Draft {
				t.Fatal("closed without withdrawing readiness")
			}
			for k, v := range patch {
				switch k {
				case "state":
					g.pr.State = v
				case "body":
					g.pr.Body = v
				case "title":
					g.pr.Title = v
				default:
					t.Fatal("unexpected mutation", k)
				}
			}
			updates++
			if unexpectedReady {
				g.pr.Draft = false
			}
			if err := json.NewEncoder(w).Encode(g.pr); err != nil {
				t.Fatal(err)
			}
			return
		}
		g.handle(w, req)
	})
	for range 2 {
		if err := r.CloseObsolete(t.Context(), 4, headSHA, baseSHA); err != nil {
			t.Fatal(err)
		}
	}
	if updates != 1 || g.pr.Title != obsoleteTitle || g.pr.State != "closed" || !g.pr.Draft || g.pr.Body != "Maintainer note\n"+obsoleteBody+"\nFollow up" ||
		len(g.checks) != 1 || g.checks[0] != "action_required" {
		t.Fatal("closure lost human text, approval or idempotence")
	}
	if err := r.Reopen(t.Context(), 4, headSHA); err != nil || updates != 2 || g.pr.State != "open" || !g.pr.Draft || strings.Contains(g.pr.Body, obsoleteBody) {
		t.Fatal("draft recreation failed", err)
	}
	if err := r.Reopen(t.Context(), 4, headSHA); !errors.Is(err, ErrStale) || updates != 2 {
		t.Fatal("already open PR accepted")
	}
	g.pr.State, unexpectedReady = "closed", true
	if err := r.Reopen(t.Context(), 4, headSHA); !errors.Is(err, ErrStale) || !g.pr.Draft || len(g.checks) != 2 {
		t.Fatal("unexpected readiness did not trigger compensation")
	}
}

func TestObsoleteAndReopenGuards(t *testing.T) {
	g := &github{t: t}
	r := repo(t, g.handle)
	for _, tc := range []string{"merged", "human", "marker", "fork", "changed PR", "changed ref", "missing ref", "base metadata", "live base", "previously ready"} {
		t.Run(tc, func(t *testing.T) {
			g.pr, g.head, g.staleBase = existing(), headSHA, false
			switch tc {
			case "merged":
				g.pr.Merged = true
			case "human":
				g.pr.User.Type = "User"
			case "marker":
				g.pr.Body = ""
			case "fork":
				g.pr.Head.Repo.ID++
			case "changed PR":
				g.pr.Head.SHA = humanSHA
			case "changed ref":
				g.head = humanSHA
			case "missing ref":
				g.head = ""
			case "base metadata":
				g.pr.Base.SHA = humanSHA
			case "live base":
				g.staleBase = true
			case "previously ready":
				g.pr.Draft = false
			}
			if tc != "previously ready" {
				if err := r.CloseObsolete(t.Context(), 4, headSHA, baseSHA); !errors.Is(err, ErrStale) {
					t.Fatal("accepted stale closure", err)
				}
			}
			if tc != "base metadata" && tc != "live base" {
				g.pr.State = "closed"
				if err := r.Reopen(t.Context(), 4, headSHA); !errors.Is(err, ErrStale) {
					t.Fatal("accepted stale recreation", err)
				}
			}
			if g.written != 0 {
				t.Fatal("stale work modified")
			}
		})
	}
}

func TestSeparatePriorityLimits(t *testing.T) {
	urgent, planned := proposal(), proposal()
	urgent.Priority, urgent.OpenLimit = "now", 1
	planned.Priority, planned.OpenLimit = "planned", 1
	rows := []pull{existing()}
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "GET" || req.URL.Path != "/pulls" {
			t.Fatal("unexpected request")
		}
		if err := json.NewEncoder(w).Encode(rows); err != nil {
			t.Fatal(err)
		}
	})
	a, err := r.authorize(t.Context(), map[string]string{"pull_requests": "read"})
	if err != nil {
		t.Fatal(err)
	}
	check := func(p Proposal, blocked bool) {
		t.Helper()
		d, err := a.beforeCreate(t.Context(), existing().User.Login, p)
		if err != nil || (d.State == "deferred-limit") != blocked {
			t.Fatalf("priority %s blocked=%t result=%+v %v", p.Priority, blocked, d, err)
		}
	}
	check(urgent, false)
	check(planned, true)
	rows[0].Body = urgentMarker + "\n" + planned.section()
	check(urgent, false)
	check(planned, true)
	rows[0].Body = "human\n" + urgent.section()
	check(urgent, true)
	check(planned, false)
	rows = append(rows, existing())
	check(urgent, true)
	check(planned, true)
	rows = nil
	urgent.OpenLimit = 0
	check(urgent, true)
	check(planned, false)
	planned.Priority = "bad"
	if planned.validate() == nil {
		t.Fatal("unknown priority accepted")
	}
	planned.Priority = "planned"
	planned.Body = urgentMarker
	if planned.validate() == nil {
		t.Fatal("injected priority marker accepted")
	}
}

func TestRecreateAmbiguousResult(t *testing.T) {
	g := &github{t: t, pr: existing(), head: headSHA}
	g.pr.State = "closed"
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method == "PATCH" && req.URL.Path == "/pulls/4" {
			g.pr.State, g.pr.Draft = "open", false
			w.WriteHeader(http.StatusGatewayTimeout)
			return
		}
		g.handle(w, req)
	})
	if err := r.Reopen(t.Context(), 4, headSHA); !status(err, http.StatusGatewayTimeout) || !g.pr.Draft || len(g.checks) != 1 || g.checks[0] != "action_required" {
		t.Fatal("ambiguous response left PR ready", err)
	}
}
