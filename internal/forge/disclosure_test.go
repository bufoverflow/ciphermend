package forge

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

const (
	privateMeta = `"private":true,"visibility":"private"`
	publicMeta  = `"private":false,"visibility":"public"`
	advisoryID  = "GHSA-aaaa-bbbb-cccc"
)

func metadataFixture(t *testing.T, r *Repo, fields func(scope string) string) {
	t.Helper()
	next := r.client.http.Transport.(mockTransport)
	r.client.http.Transport = mockTransport(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.URL.Path != "/repos/demo/sample" {
			next(w, req)
			return
		}
		grant, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "))
		if err != nil || len(grant) == 0 {
			t.Fatal("metadata without authentication")
		}
		fmt.Fprintf(w, `{"id":9,"node_id":"repo-node","default_branch":"main","full_name":"demo/sample",%s}`, fields(string(grant)))
	})
}

func TestPrivateRequiresFreshMatchingMetadata(t *testing.T) {
	r := repo(t, func(http.ResponseWriter, *http.Request) { t.Fatal("unexpected operation") })
	var data string
	metadataFixture(t, r, func(scope string) string {
		if scope != `{"metadata":"read"}` {
			t.Fatal("unexpected grant", scope)
		}
		return data
	})
	for _, tc := range []struct {
		fields           string
		private, invalid bool
	}{
		{privateMeta, true, false}, {publicMeta, false, false}, {`"private":true,"visibility":"internal"`, false, false},
		{`"private":true`, false, true}, {`"visibility":"private"`, false, true}, {`"private":false,"visibility":"private"`, false, true},
		{privateMeta + `,"id":12`, false, true}, {privateMeta + `,"full_name":"demo/fake"`, false, true},
		{privateMeta + `,"default_branch":"other"`, false, true},
	} {
		data = tc.fields
		got, err := r.Private(t.Context())
		if got != tc.private || (err != nil) != tc.invalid {
			t.Fatalf("metadata %s: private=%v error=%v", data, got, err)
		}
	}
}

func TestPrivatePublicationChecksEveryWrite(t *testing.T) {
	p := proposal()
	p.PrivateOnly, p.Ready = true, false
	g := &github{t: t}
	r := repo(t, g.handle)
	visibility := privateMeta
	metadataFixture(t, r, func(string) string { return visibility })
	if got, err := r.Publish(t.Context(), p); err != nil || got.State != "investigation-draft" || g.written == 0 {
		t.Fatal(got, err)
	}
	writes := g.written
	// Repeat with the repository made public between each pair of writes,
	// including immediately after the final check-run.
	for n := 0; n <= writes; n++ {
		g := &github{t: t}
		r := repo(t, g.handle)
		metadataFixture(t, r, func(string) string {
			if g.written >= n {
				return publicMeta
			}
			return privateMeta
		})
		if _, err := r.Publish(t.Context(), p); !errors.Is(err, ErrStale) || g.written != n {
			t.Fatalf("visibility changed at write %d: writes=%d err=%v", n, g.written, err)
		}
	}
	// No shared authorization state, even across grants for one Repo.
	scoped, err := r.publicationGrant(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	visibility = publicMeta
	if _, err := r.authorizePublication(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := scoped.graphql(t.Context(), "", nil, nil); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if err := scoped.rest(t.Context(), "POST", "/labels", nil, nil); !errors.Is(err, ErrStale) {
		t.Fatal(err)
	}
	if g.written != writes {
		t.Fatal("private write escaped guard")
	}
}

func disclosureFixture() Disclosure {
	return Disclosure{Key: strings.Repeat("a", 64), Summary: "Review migration", Description: "Private detail", Ecosystem: "other"}
}

func TestDraftAdvisoryAndReconciliation(t *testing.T) {
	d := disclosureFixture()
	posts := 0
	scope := "write"
	rows := []advisory{}
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Scope") != `{"repository_advisories":"`+scope+`"}` || req.URL.Path != "/security-advisories" {
			t.Fatal("unexpected endpoint or scope", req.URL, req.Header.Get("Scope"))
		}
		switch req.Method {
		case "GET":
			if req.URL.RawQuery != "per_page=100" {
				t.Fatal("must list all advisory states", req.URL)
			}
			json.NewEncoder(w).Encode(rows)
		case "POST":
			posts++
			var body map[string]any
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			description := d.Description + "\n\n<!-- ciphermend:advisory:" + d.Key + " -->"
			expected := map[string]any{
				"summary": d.Summary, "description": description, "severity": nil,
				"vulnerabilities": []any{map[string]any{
					"package":                  map[string]any{"ecosystem": "other", "name": nil},
					"vulnerable_version_range": nil, "patched_versions": nil,
				}},
			}
			if !reflect.DeepEqual(body, expected) {
				t.Fatal("unexpected draft fields", body)
			}
			if req.URL.RawQuery != "" {
				t.Fatal(req.URL)
			}
			rows = append(rows, advisory{ID: advisoryID, State: "draft", Description: description})
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(rows[0])
		default:
			t.Fatal(req.Method)
		}
	})
	id, err := r.DraftAdvisory(t.Context(), d)
	if err != nil || id != advisoryID || posts != 1 {
		t.Fatal(id, err, posts)
	}
	for _, state := range []string{"draft", "published", "closed", "triage"} {
		rows[0].State = state
		id, err := r.DraftAdvisory(t.Context(), d)
		if err != nil || id != advisoryID || posts != 1 {
			t.Fatal(state, id, err, posts)
		}
	}
	scope = "read"
	if id, err := r.LookupAdvisory(t.Context(), d.Key); err != nil || id != advisoryID {
		t.Fatal(id, err)
	}
	if id, err := r.LookupAdvisory(t.Context(), strings.Repeat("b", 64)); err != nil || id != "" {
		t.Fatal(id, err)
	}
}

func TestDraftAdvisoryNeverRetriesUncertainDispatch(t *testing.T) {
	d := disclosureFixture()
	for _, mode := range []string{"server", "published", "bad-marker", "bad-id", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			posts := 0
			r := repo(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method == "GET" {
					fmt.Fprint(w, "[]")
					return
				}
				posts++
				row := advisory{ID: advisoryID, State: "draft", Description: disclosureMarker(d.Key)}
				switch mode {
				case "server":
					http.Error(w, d.Description, 500)
					return
				case "published":
					row.State = "published"
				case "bad-marker":
					row.Description = "missing"
				case "bad-id":
					row.ID = "../../private"
				case "malformed":
					fmt.Fprint(w, d.Description)
					return
				}
				json.NewEncoder(w).Encode(row)
			})
			for range 2 {
				id, err := r.DraftAdvisory(t.Context(), d)
				if id != "" || !errors.Is(err, ErrAdvisoryPending) || strings.Contains(err.Error(), d.Description) {
					t.Fatal(id, err)
				}
			}
			if posts != 1 {
				t.Fatal(posts)
			}
		})
	}
}

func TestAdvisoryPaginationAndListFailures(t *testing.T) {
	d := disclosureFixture()
	var mode string
	r := repo(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "GET" || req.URL.Host != "mock.invalid" || req.URL.Path != "/security-advisories" {
			t.Fatal("unexpected request", req.Method, req.URL)
		}
		switch mode {
		case "error":
			http.Error(w, d.Description, 403)
		case "malformed":
			fmt.Fprint(w, "null")
		case "bad-id":
			fmt.Fprint(w, `[{"ghsa_id":"wrong"}]`)
		case "missing-cursor":
			w.Header().Set("Link", `<https://example.invalid/other>; rel="next"`)
			fmt.Fprint(w, "[]")
		case "cycle", "valid":
			if req.URL.Query().Get("after") == "" || mode == "cycle" {
				w.Header().Set("Link", `<https://example.invalid/other?after=cursor%26bad%3Dyes>; rel="next"`)
				fmt.Fprint(w, "[]")
				return
			}
			if req.URL.RawQuery != "per_page=100&after=cursor%26bad%3Dyes" {
				t.Fatal(req.URL)
			}
			json.NewEncoder(w).Encode([]advisory{{ID: advisoryID, State: "published", Description: disclosureMarker(d.Key)}})
		}
	})
	for _, m := range []string{"error", "malformed", "bad-id", "missing-cursor", "cycle", "valid"} {
		mode = m
		id, err := r.DraftAdvisory(t.Context(), d)
		if mode == "valid" {
			if err != nil || id != advisoryID {
				t.Fatal(id, err)
			}
		} else if err == nil || id != "" || strings.Contains(err.Error(), d.Description) {
			t.Fatal(mode, id, err)
		}
	}
}

func TestDisclosureRejectsInvalidFieldsBeforeAuthorization(t *testing.T) {
	r := new(Repo)
	for _, mutate := range []func(*Disclosure){
		func(d *Disclosure) { d.Key = strings.Repeat("A", 64) },
		func(d *Disclosure) { d.Summary = "\ninternal" },
		func(d *Disclosure) { d.Description = " " },
		func(d *Disclosure) { d.Description = strings.Repeat("x", (32<<10)+1) },
		func(d *Disclosure) { d.Description = disclosureMarker(d.Key) },
		func(d *Disclosure) { d.Package = "abc\x00" },
		func(d *Disclosure) { d.Fixed = "\xff" },
		func(d *Disclosure) { d.Ecosystem = "unknown" },
		func(d *Disclosure) { d.Severity = "unknown" },
	} {
		d := disclosureFixture()
		mutate(&d)
		if _, err := r.DraftAdvisory(t.Context(), d); !errors.Is(err, ErrUnsupported) {
			t.Fatal(err)
		}
	}
	if _, err := r.LookupAdvisory(t.Context(), "bad"); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
}
