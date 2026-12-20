package inventory

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }
func response(status int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestOSVHydrationPaginationAndWithdrawals(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", manifest+"require example.org/private v1.2.3\nrequire github.com/cloudflare/circl v1.0.0\n")
	var calls []string
	client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		calls = append(calls, req.Method+" "+req.URL.Path)
		switch req.URL.Path {
		case "/v1/querybatch":
			var payload struct{ Queries []query }
			if err := json.NewDecoder(req.Body).Decode(&payload); err != nil {
				t.Fatal(err)
			}
			q := payload.Queries
			switch len(q) {
			case 2:
				if q[0].Package.Name != "github.com/cloudflare/circl" || q[1].Package.Name != "golang.org/x/crypto" || q[1].Version != "0.31.0" {
					t.Fatal(q)
				}
				return response(200, `{"results":[{},{"vulns":[{"id":"GO-TEST-01"}],"next_page_token":"cursor"}]}`)
			case 1:
				if q[0].PageToken != "cursor" || q[0].Package.Name != "golang.org/x/crypto" {
					t.Fatal(q)
				}
				return response(200, `{"results":[{"vulns":[{"id":"GHSA-TEST-03"},{"id":"GO-TEST-01"}]}]}`)
			}
			t.Fatal("unexpected query", q)
		case "/v1/vulns/GO-TEST-01":
			return response(200, advisory)
		case "/v1/vulns/GHSA-TEST-03":
			return response(200, strings.Replace(advisory, "GO-TEST-01", "GHSA-TEST-03", 1))
		case "/v1/vulns/GO-OLD-04":
			return response(200, `{"id":"GO-OLD-04","withdrawn":"2026-01-01T00:00:00Z"}`)
		}
		return response(404, "")
	})}
	r := scan(t, root, Options{OSVURL: "https://osv.example", Client: client, PreviousIDs: []string{"GO-OLD-04"}})
	if !slices.Equal(calls, []string{"POST /v1/querybatch", "POST /v1/querybatch", "GET /v1/vulns/GHSA-TEST-03", "GET /v1/vulns/GO-OLD-04", "GET /v1/vulns/GO-TEST-01"}) {
		t.Fatal(calls)
	}
	if len(r.Findings) != 1 || len(r.Withdrawn) != 1 || r.Withdrawn[0] != "GO-OLD-04" {
		t.Fatal(r)
	}
	f := r.Findings[0]
	if f.Advisory != "CVE-TEST-02" || len(f.Sources) != 2 || len(f.Aliases) != 3 || f.Fixed != "v0.35.0" {
		t.Fatal(f)
	}
}

func TestOSVFailClosed(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", manifest)
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"rate limit", 429, ""},
		{"redirect", 302, ""},
		{"page loop", 200, `{"results":[{"next_page_token":"same"}]}`},
		{"mismatched identity", 200, `{"results":[{"vulns":[{"id":"TEST-01"}]}]}`},
		{"ID traversal", 200, `{"results":[{"vulns":[{"id":"../secret"}]}]}`},
		{"partial", 200, `{"results":[]}`},
		{"null result", 200, `{"results":[null]}`},
		{"stale hydration", 200, `{"results":[{"vulns":[{"id":"GO-TEST-01","modified":"2025-01-15T00:00:00Z"}]}]}`},
		{"oversized", 200, strings.Repeat(" ", 2<<20+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := 0
			client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
				requests++
				if req.Method == "GET" {
					return response(200, advisory)
				}
				return response(tc.status, tc.body)
			})}
			r, err := Scan(t.Context(), root, Options{OSVURL: "https://osv.example/v1", Client: client})
			if err == nil || len(r.Findings) != 0 || requests > 2 {
				t.Fatal(r, err, requests)
			}
		})
	}
}
