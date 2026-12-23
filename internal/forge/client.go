// Package forge implements the trusted GitHub App boundary. It does not run git,
// execute repository code or expose installation credentials to callers.
//
// The supported target is GitHub.com. Archives must match a complete Git tree
// of regular files. Unsupported links, submodules or export substitutions stop
// the snapshot. Only additions and replacements of UTF-8 files are supported.
// External-bot association recognizes Go module upgrades and is read-only.
//
// The controller owns disclosure, acceptance, persistent delivery leases and
// scheduling. It must send only approved public-facing text and validated files
// to this package. Release preparation is PR text only. No branch protection,
// merge, tag, release publication or deployment operation is performed.
package forge

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const apiVersion = "2026-03-10"

var (
	ErrStale       = errors.New("stale_input: GitHub repository or branch changed")
	ErrUnsupported = errors.New("unsupported_capability: repository exceeds supported source format or limits")
	errReply       = errors.New("invalid GitHub response")
	validName      = regexp.MustCompile("^[a-zA-Z0-9_.-]+$")
	commitID       = regexp.MustCompile("^[0-9a-f]{40}$")
)

// APIError contains retry guidance, never a response body, URL or token.
type APIError struct {
	Status  int
	RetryAt time.Time
}

func (e *APIError) Error() string { return fmt.Sprintf("GitHub HTTP %d", e.Status) }

func status(err error, code int) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == code
}

type Client struct {
	appID   int64
	key     *rsa.PrivateKey
	actions *actionsGrant
	base    string
	http    *http.Client
	// Serialize publishers across Repo handles sharing this client. Distributed
	// workers must also hold the controller's per-repository publication lease.
	publish    [64]sync.Mutex
	advisories sync.Map // Disclosure keys already submitted, including ambiguous results.
}

type Repo struct {
	client             *Client
	installation, id   int64
	name, node, branch string
}

// auth is local to a single operation. Never reuse a worker's token to publish.
type auth struct {
	*Repo
	token       string
	visibility  string
	privateOnly bool
}

func New(appID int64, keyPEM []byte, baseURL string) (*Client, error) {
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("invalid GitHub API base URL")
	}
	block, _ := pem.Decode(keyPEM)
	if appID <= 0 || block == nil {
		return nil, errors.New("invalid GitHub App credentials")
	}
	key, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		k, _ := x509.ParsePKCS8PrivateKey(block.Bytes)
		key, _ = k.(*rsa.PrivateKey)
	}
	if key == nil || key.N.BitLen() < 2048 || key.Validate() != nil {
		return nil, errors.New("invalid GitHub App RSA key")
	}
	return &Client{appID: appID, key: key, base: strings.TrimSuffix(baseURL, "/"), http: githubHTTP()}, nil
}

func githubHTTP() *http.Client {
	return &http.Client{
		Timeout:       90 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (c *Client) jwt() (string, error) {
	now := time.Now().Unix()
	claims, err := json.Marshal(map[string]int64{"iss": c.appID, "iat": now - 60, "exp": now + 480})
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding.EncodeToString
	token := enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc(claims)
	digest := sha256.Sum256([]byte(token))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return token + "." + enc(sig), nil
}

func (c *Client) request(ctx context.Context, method, target, token string, data any) (*http.Response, error) {
	var body io.Reader
	if data != nil {
		buf, err := json.Marshal(data)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(buf)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return nil, errors.New("invalid GitHub request")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("User-Agent", "Ciphermend")
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// Transport errors may include an archive's signed URL.
		return nil, errors.New("GitHub transport failure")
	}
	return resp, nil
}

func apiError(resp *http.Response) error {
	e := &APIError{Status: resp.StatusCode}
	if sec, err := strconv.ParseInt(resp.Header.Get("Retry-After"), 10, 32); err == nil && sec >= 0 {
		e.RetryAt = time.Now().Add(time.Duration(sec) * time.Second)
	} else if reset, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil && resp.Header.Get("X-RateLimit-Remaining") == "0" {
		e.RetryAt = time.Unix(reset, 0)
	}
	return e
}

func (c *Client) call(ctx context.Context, method, path, token string, in, out any) error {
	resp, err := c.request(ctx, method, c.base+path, token, in)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return apiError(resp)
	}
	const limit = 16 << 20
	buf, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(buf) > limit || (out != nil && json.Unmarshal(buf, out) != nil) {
		return errReply
	}
	return nil
}

func (a *auth) rest(ctx context.Context, method, path string, in, out any) error {
	if a.privateOnly && method != http.MethodGet {
		if err := a.identity(ctx); err != nil {
			return err
		}
	}
	return a.client.call(ctx, method, "/repos/"+a.name+path, a.token, in, out)
}

func (a *auth) graphql(ctx context.Context, query string, input any, out any) error {
	if a.privateOnly {
		if err := a.identity(ctx); err != nil {
			return err
		}
	}
	req := map[string]any{"query": query, "variables": map[string]any{"input": input}}
	var result struct {
		Errors []json.RawMessage
		Data   json.RawMessage
	}
	if err := a.client.call(ctx, "POST", "/graphql", a.token, req, &result); err != nil {
		return err
	}
	if len(result.Errors) != 0 || json.Unmarshal(result.Data, out) != nil {
		return errors.New("GitHub GraphQL mutation rejected")
	}
	return nil
}

func component(name string) bool { return name != "." && name != ".." && validName.MatchString(name) }

func repositoryName(fullName string) bool {
	owner, name, ok := strings.Cut(fullName, "/")
	return ok && component(owner) && component(name)
}

func (c *Client) Installation(ctx context.Context, installationID, repoID int64, fullName string) (*Repo, error) {
	if !repositoryName(fullName) || installationID <= 0 || repoID <= 0 {
		return nil, errors.New("invalid GitHub repository identity")
	}
	r := &Repo{client: c, installation: installationID, id: repoID, name: fullName}
	if c.actions != nil {
		if err := r.verifyActionsScope(ctx); err != nil {
			return nil, err
		}
	}
	_, err := r.authorize(ctx, map[string]string{"metadata": "read"})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (r *Repo) DefaultBranch() string { return r.branch }

func (r *Repo) authorize(ctx context.Context, permissions map[string]string) (*auth, error) {
	return r.grant(ctx, permissions, false)
}

// The visibility constraint belongs to a single operation. A simultaneous
// public workflow using this Repo must never be able to relax the constraint.
func (r *Repo) grant(ctx context.Context, permissions map[string]string, privateOnly bool) (*auth, error) {
	if grant := r.client.actions; grant != nil {
		if !grant.allows(r, permissions) {
			return nil, ErrUnsupported
		}
		a := &auth{Repo: r, token: grant.token, privateOnly: privateOnly}
		if err := a.identity(ctx); err != nil {
			return nil, err
		}
		return a, nil
	}
	jwt, err := r.client.jwt()
	if err != nil {
		return nil, err
	}
	req := map[string]any{"repository_ids": []int64{r.id}, "permissions": permissions}
	var grant struct {
		Token   string
		Expires time.Time `json:"expires_at"`
	}
	if err := r.client.call(ctx, "POST", fmt.Sprintf("/app/installations/%d/access_tokens", r.installation), jwt, req, &grant); err != nil {
		return nil, err
	}
	if grant.Token == "" || !grant.Expires.After(time.Now()) {
		return nil, errReply
	}
	a := &auth{Repo: r, token: grant.Token, privateOnly: privateOnly}
	if err := a.identity(ctx); err != nil {
		return nil, err
	}
	return a, nil
}

// A valid public repository name alone is insufficient proof of membership.
// Scope the token by numeric ID, then verify the current name and default branch.
func (a *auth) identity(ctx context.Context) error {
	var repo struct {
		ID         int64
		Name       string `json:"full_name"`
		Node       string `json:"node_id"`
		Branch     string `json:"default_branch"`
		Private    *bool  `json:"private"`
		Visibility string `json:"visibility"`
	}
	if err := a.rest(ctx, "GET", "", nil, &repo); err != nil {
		return err
	}
	if repo.ID != a.id || !strings.EqualFold(repo.Name, a.name) || repo.Node == "" || repo.Branch == "" {
		return ErrStale
	}
	a.visibility = ""
	if repo.Private != nil {
		switch {
		case repo.Visibility == "private" && *repo.Private:
			a.visibility = "private"
		case repo.Visibility == "public" && !*repo.Private:
			a.visibility = "public"
		case repo.Visibility == "internal":
			a.visibility = "internal"
		}
	}
	if a.privateOnly && a.visibility != "private" {
		return ErrStale
	}
	if a.node == "" {
		a.node, a.branch = repo.Node, repo.Branch
	} else if repo.Node != a.node || repo.Branch != a.branch {
		return ErrStale
	}
	return nil
}

func (c *Client) bot(ctx context.Context) (string, error) {
	if c.actions != nil {
		return actionsBot, nil
	}
	jwt, err := c.jwt()
	if err != nil {
		return "", err
	}
	var app struct {
		ID   int64
		Slug string
	}
	if err := c.call(ctx, "GET", "/app", jwt, nil, &app); err != nil {
		return "", err
	}
	if app.ID != c.appID || !component(app.Slug) {
		return "", errReply
	}
	return app.Slug + "[bot]", nil
}
