package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Private checks fresh authenticated metadata. Internal access does not
// establish that only the designated mirror collaborators can read the repo.
func (r *Repo) Private(ctx context.Context) (bool, error) {
	a, err := r.authorize(ctx, map[string]string{"metadata": "read"})
	if err != nil {
		return false, err
	}
	if a.visibility == "" {
		return false, errReply
	}
	return a.visibility == "private", nil
}

type Disclosure struct {
	Key, Summary, Description, Ecosystem, Package, Affected, Fixed, Severity string
}

var (
	disclosureKey      = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ghsaID             = regexp.MustCompile(`^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$`)
	ErrAdvisoryPending = errors.New("draft advisory requires reconciliation")
)

func (d Disclosure) valid() bool {
	if !disclosureKey.MatchString(d.Key) || len(d.Summary) > 256 || len(d.Description) > 32<<10 ||
		strings.TrimSpace(d.Summary) == "" || strings.TrimSpace(d.Description) == "" || len(d.Package) > 256 || len(d.Affected) > 512 || len(d.Fixed) > 512 {
		return false
	}
	for _, v := range []string{d.Summary, d.Description, d.Package, d.Affected, d.Fixed} {
		if !utf8.ValidString(v) || strings.ContainsRune(v, 0) || strings.Contains(strings.ToLower(v), "<!-- ciphermend:") {
			return false
		}
	}
	if strings.ContainsAny(d.Summary+d.Package+d.Affected+d.Fixed, "\r\n") {
		return false
	}
	switch d.Ecosystem {
	case "rubygems", "npm", "pip", "maven", "nuget", "composer", "go", "rust", "erlang", "actions", "pub", "other", "swift":
	default:
		return false
	}
	switch d.Severity {
	case "", "low", "medium", "high", "critical":
		return true
	default:
		return false
	}
}

type advisory struct {
	ID          string `json:"ghsa_id"`
	State       string `json:"state"`
	Description string `json:"description"`
}

func disclosureMarker(key string) string {
	return "<!-- ciphermend:advisory:" + key + " -->"
}

// Always address the configured repository. Extract only the opaque cursor
// from Link and never follow a server-provided URL with an installation token.
func advisoryCursor(header http.Header) (string, error) {
	next := ""
	for _, link := range header.Values("Link") {
		for item := range strings.SplitSeq(link, ",") {
			target, rel, ok := strings.Cut(strings.TrimSpace(item), ";")
			if !ok {
				return "", errReply
			}
			if strings.TrimSpace(rel) != `rel="next"` {
				switch strings.TrimSpace(rel) {
				case `rel="prev"`, `rel="first"`, `rel="last"`:
					continue
				default:
					return "", errReply
				}
			}
			if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") || next != "" {
				return "", errReply
			}
			u, err := url.Parse(target[1 : len(target)-1])
			if err != nil {
				return "", errReply
			}
			next = u.Query().Get("after")
			if next == "" || len(next) > 2048 {
				return "", errReply
			}
		}
	}
	return next, nil
}

func (a *auth) advisoryPage(ctx context.Context, after string) ([]advisory, string, error) {
	target := a.client.base + "/repos/" + a.name + "/security-advisories?per_page=100"
	if after != "" {
		target += "&after=" + url.QueryEscape(after)
	}
	resp, err := a.client.request(ctx, "GET", target, a.token, nil)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", apiError(resp)
	}
	const limit = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var rows []advisory
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > 100 {
		return nil, "", errReply
	}
	next, err := advisoryCursor(resp.Header)
	return rows, next, err
}

// Search all visible states. A previously published, closed or triaged
// advisory is a terminal match. Never modify it or create a second draft.
func (a *auth) lookupAdvisory(ctx context.Context, key string) (string, error) {
	marker := disclosureMarker(key)
	after := ""
	seen := map[string]bool{}
	for range 100 {
		rows, next, err := a.advisoryPage(ctx, after)
		if err != nil {
			return "", err
		}
		for _, row := range rows {
			if !ghsaID.MatchString(row.ID) {
				return "", errReply
			}
			if strings.Contains(row.Description, marker) {
				return row.ID, nil
			}
		}
		if next == "" {
			return "", nil
		}
		if seen[next] {
			return "", errReply
		}
		seen[next] = true
		after = next
	}
	return "", ErrUnsupported
}

// LookupAdvisory is read-only. A controller with a durable pending dispatch
// must use this method after restart instead of retrying the creation.
func (r *Repo) LookupAdvisory(ctx context.Context, key string) (string, error) {
	if !disclosureKey.MatchString(key) {
		return "", ErrUnsupported
	}
	a, err := r.authorize(ctx, map[string]string{"repository_advisories": "read"})
	if err != nil {
		return "", err
	}
	return a.lookupAdvisory(ctx, key)
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// DraftAdvisory only uses the draft creation endpoint. No state, credit,
// notification, CVE request, private fork or publication mutation is allowed.
func (r *Repo) DraftAdvisory(ctx context.Context, d Disclosure) (string, error) {
	if !d.valid() {
		return "", ErrUnsupported
	}
	lock := &r.client.publish[r.id%int64(len(r.client.publish))]
	lock.Lock()
	defer lock.Unlock()
	a, err := r.authorize(ctx, map[string]string{"repository_advisories": "write"})
	if err != nil {
		return "", err
	}
	id, err := a.lookupAdvisory(ctx, d.Key)
	if err != nil || id != "" {
		return id, err
	}
	if err := a.identity(ctx); err != nil {
		return "", err
	}
	// Retain no private advisory text. Suppress a duplicate on a lagging
	// list response, including when the previous POST result was ambiguous.
	key := fmt.Sprintf("%d/%d/%s", r.installation, r.id, d.Key)
	if _, sent := r.client.advisories.LoadOrStore(key, struct{}{}); sent {
		return "", ErrAdvisoryPending
	}
	marker := disclosureMarker(d.Key)
	body := map[string]any{
		"summary": d.Summary, "description": d.Description + "\n\n" + marker, "severity": nullable(d.Severity),
		"vulnerabilities": []any{map[string]any{
			"package":                  map[string]any{"ecosystem": d.Ecosystem, "name": nullable(d.Package)},
			"vulnerable_version_range": nullable(d.Affected), "patched_versions": nullable(d.Fixed),
		}},
	}
	var created advisory
	err = a.rest(ctx, "POST", "/security-advisories", body, &created)
	if err != nil {
		return "", errors.Join(ErrAdvisoryPending, err)
	}
	if created.State != "draft" || !ghsaID.MatchString(created.ID) || !strings.Contains(created.Description, marker) {
		return "", ErrAdvisoryPending
	}
	return created.ID, nil
}
