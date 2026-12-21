package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/tools/native"
)

func testSummary(t *testing.T) native.Summary {
	t.Helper()
	t.Setenv("GITHUB_REPOSITORY_ID", "25")
	t.Setenv("GITHUB_SHA", strings.Repeat("b", 40))
	t.Setenv("GITHUB_RUN_ID", "33")
	t.Setenv("GITHUB_RUN_ATTEMPT", "1")
	t.Setenv("GITHUB_REF", "refs/heads/main")
	return native.Summary{Run: native.Current(), Uses: 6, Completed: 22, OSV: true}
}

type write struct {
	method, path string
	data         map[string]string
}

func fake(t *testing.T, issues []string, writes *[]write) request {
	t.Helper()
	page := 1
	return func(method, path string, body, result any) error {
		if method != "GET" {
			*writes = append(*writes, write{method, path, body.(map[string]string)})
			return nil
		}
		var raw string
		switch {
		case path == "":
			raw = `{"id":25,"default_branch":"main"}`
		case path == "/git/ref/heads/main":
			raw = `{"object":{"sha":"` + strings.Repeat("b", 40) + `"}}`
		case strings.HasPrefix(path, "/issues?state=all&creator=github-actions%5Bbot%5D&per_page=100&page="):
			if len(issues) == 0 || !strings.HasSuffix(path, fmt.Sprintf("page=%d", page)) {
				t.Fatalf("unexpected page %s", path)
			}
			raw, issues = issues[0], issues[1:]
			page++
		default:
			t.Fatalf("unexpected GET %s", path)
		}
		return json.Unmarshal([]byte(raw), result)
	}
}

func TestDashboardOwnershipAndPagination(t *testing.T) {
	s := testSummary(t)
	const owned = `{"number":42,"body":"<!-- ciphermend:inventory:v1:25 -->\nbody","user":{"login":"github-actions[bot]","type":"Bot"}}`
	for _, tc := range []struct {
		name         string
		pages        []string
		method, path string
	}{
		{"absent", []string{"[]"}, "POST", "/issues"},
		{"human", []string{"[" + strings.Replace(owned, "Bot", "User", 1) + "]"}, "POST", "/issues"},
		{"foreign", []string{"[" + strings.Replace(owned, "v1:25", "v1:15", 1) + "]"}, "POST", "/issues"},
		{"pull-request", []string{"[" + strings.Replace(owned, `"number"`, `"pull_request":{},"number"`, 1) + "]"}, "POST", "/issues"},
		{"second-page", []string{"[" + strings.Repeat("{},", 99) + "{}]", "[" + owned + "]"}, "PATCH", "/issues/42"},
		{"ambiguous", []string{"[" + owned + "," + owned + "]"}, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var writes []write
			err := dashboard(fake(t, tc.pages, &writes), s)
			if tc.method == "" {
				if err == nil || len(writes) != 0 {
					t.Fatal("overwrote ambiguous dashboard")
				}
				return
			}
			if err != nil || len(writes) != 1 || writes[0].method != tc.method || writes[0].path != tc.path {
				t.Fatal(err, writes)
			}
			body := writes[0].data["body"]
			if !strings.HasPrefix(body, "<!-- ciphermend:inventory:v1:25 -->\n") || !strings.Contains(body, "|22|0|0|0|6|") {
				t.Fatal(body)
			}
		})
	}
}

func TestPublicationFences(t *testing.T) {
	const payload = "example"
	for _, scenario := range []string{"pass", "head", "run", "branch", "repository", "payload", "partial", "no-advisory-source"} {
		t.Run(scenario, func(t *testing.T) {
			s := testSummary(t)
			s.AlertsDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
			switch scenario {
			case "head":
				t.Setenv("GITHUB_SHA", strings.Repeat("c", 40))
				s.Run = native.Current()
			case "run":
				s.RunID = "20"
			case "branch":
				t.Setenv("GITHUB_REF", "refs/heads/feature")
			case "repository":
				t.Setenv("GITHUB_REPOSITORY_ID", "101")
				s.Run = native.Current()
			case "payload":
				s.AlertsDigest = strings.Repeat("b", 64)
			case "partial":
				s.Partial = true
			case "no-advisory-source":
				s.OSV = false
			}
			var writes []write
			err := alerts(fake(t, nil, &writes), s, payload)
			if scenario == "pass" {
				if err != nil || len(writes) != 1 || writes[0].path != "/code-scanning/sarifs" || writes[0].data["commit_sha"] != s.SHA {
					t.Fatal(err, writes)
				}
				return
			}
			if err == nil || len(writes) > 0 {
				t.Fatal("failed open")
			}
		})
	}
}
