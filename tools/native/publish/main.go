// Publisher uses only the standard library and never checks out target source.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/tools/native"
)

type request func(method, path string, body, result any) error

var rejected = errors.New("publication checks failed")

func github(repo, token string) request {
	client := http.Client{
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(method, path string, body, result any) error {
		var reader io.Reader
		if body != nil {
			data, err := json.Marshal(body)
			if err != nil {
				return err
			}
			reader = bytes.NewReader(data)
		}
		req, err := http.NewRequest(method, "https://api.github.com/repos/"+repo+path, reader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return fmt.Errorf("GitHub request returned %d", resp.StatusCode)
		}
		if result == nil {
			return nil
		}
		return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(result)
	}
}

func current(call request, s native.Summary) bool {
	var repo struct {
		ID            int64
		DefaultBranch string `json:"default_branch"`
	}
	var branch struct{ Object struct{ SHA string } }
	return call("GET", "", nil, &repo) == nil && strconv.FormatInt(repo.ID, 10) == s.Repository && repo.DefaultBranch != "" &&
		os.Getenv("GITHUB_REF") == "refs/heads/"+repo.DefaultBranch &&
		call("GET", "/git/ref/heads/"+url.PathEscape(repo.DefaultBranch), nil, &branch) == nil &&
		branch.Object.SHA == s.SHA && s.Valid(time.Now())
}

func dashboard(call request, s native.Summary) error {
	marker := "<!-- ciphermend:inventory:v1:" + s.Repository + " -->"
	number := 0
	for page := 1; ; page++ {
		if page > 100 {
			return rejected
		}
		var issues []struct {
			Number int
			User   struct{ Login, Type string }
			Body   string
			PR     json.RawMessage `json:"pull_request"`
		}
		path := fmt.Sprintf("/issues?state=all&creator=github-actions%%5Bbot%%5D&per_page=100&page=%d", page)
		if err := call("GET", path, nil, &issues); err != nil {
			return err
		}
		for _, issue := range issues {
			if issue.User.Login != "github-actions[bot]" || issue.User.Type != "Bot" || len(issue.PR) > 0 || !strings.HasPrefix(issue.Body, marker+"\n") {
				continue
			}
			if number != 0 || issue.Number <= 0 {
				return rejected
			}
			number = issue.Number
		}
		if len(issues) < 100 {
			break
		}
	}
	status := "Completed"
	if s.Partial {
		status = "Incomplete"
	}
	body := fmt.Sprintf("%s\n## Ciphermend inventory\n\n%s at `%s`.\n\n"+
		"|Files scanned|Failed|Unsupported|Excluded|Crypto occurrences|Package entries|Public advisory matches|\n"+
		"|---:|---:|---:|---:|---:|---:|---:|\n|%d|%d|%d|%d|%d|%d|%d|\n\n"+
		"OSV enabled **%t** · Signed registry enabled **%t**\n\n"+
		"Counts cover supported static checks. Zero matches do not establish safety or runtime reachability.",
		marker, status, s.SHA, s.Completed, s.Failed, s.Unsupported, s.Excluded, s.Uses, s.Dependencies, s.Alerts, s.OSV, s.Registry != "")
	if !current(call, s) {
		return rejected
	}
	if number != 0 {
		return call("PATCH", fmt.Sprintf("/issues/%d", number), map[string]string{"body": body}, nil)
	}
	return call("POST", "/issues", map[string]string{"title": "Ciphermend inventory", "body": body}, nil)
}

func alerts(call request, s native.Summary, payload string) error {
	if s.Partial || !s.OSV && s.Registry == "" || len(payload) == 0 || len(payload) > 96<<10 ||
		s.AlertsDigest != fmt.Sprintf("%x", sha256.Sum256([]byte(payload))) || !current(call, s) {
		return rejected
	}
	return call("POST", "/code-scanning/sarifs", map[string]string{"commit_sha": s.SHA, "ref": os.Getenv("GITHUB_REF"), "sarif": payload}, nil)
}

func publish() error {
	var s native.Summary
	repo, token := os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GH_TOKEN")
	if !regexp.MustCompile(`^[a-zA-Z0-9-]+/[a-zA-Z0-9_.-]+$`).MatchString(repo) || token == "" ||
		json.Unmarshal([]byte(os.Getenv("SUMMARY")), &s) != nil || !s.Valid(time.Now()) {
		return rejected
	}
	call := github(repo, token)
	switch os.Getenv("MODE") {
	case "dashboard":
		return dashboard(call, s)
	case "alerts":
		return alerts(call, s, os.Getenv("ALERTS"))
	}
	return rejected
}

func main() {
	if publish() != nil {
		fmt.Fprintln(os.Stderr, "Publication stopped. Check the current branch, scan completeness, dashboard ownership and repository permissions.")
		os.Exit(1)
	}
}
