package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

var errActions = errors.New("worker session unavailable")

func client() *http.Client {
	return &http.Client{
		Timeout:       60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Never log HTTP bodies, bearer tokens, or URLs that may contain credentials.
func request(ctx context.Context, c *http.Client, endpoint, token string, payload any) (io.ReadCloser, error) {
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, errActions
		}
		method = http.MethodPost
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, errActions
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := c.Do(req)
	if err != nil {
		return nil, errActions
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		resp.Body.Close()
		return nil, errActions
	}
	return resp.Body, nil
}

func requestJSON(ctx context.Context, c *http.Client, endpoint, token string, payload, reply any) error {
	body, err := request(ctx, c, endpoint, token, payload)
	if err != nil {
		return err
	}
	defer body.Close()
	if reply == nil {
		return nil
	}
	const maxBody = 3 << 20
	data, err := io.ReadAll(io.LimitReader(body, maxBody+1))
	if err != nil || len(data) > maxBody || json.Unmarshal(data, reply) != nil {
		return errActions
	}
	return nil
}

// Actions is the trusted supervisor entry point for the pinned reusable
// workflow. No GitHub API tokens or repository checkout are required.
func Actions(ctx context.Context) error {
	return actions(ctx, client(), os.Getenv, docker)
}

func actions(ctx context.Context, c *http.Client, env func(string) string, run executor) error {
	id := env("CIPHERMEND_JOB_ID")
	origin := strings.TrimSuffix(env("CIPHERMEND_URL"), "/")
	controller, err := url.Parse(origin)
	if err != nil || controller.Scheme != "https" || controller.Hostname() == "" || controller.User != nil || origin != "https://"+controller.Host || !jobIDPattern.MatchString(id) {
		return errActions
	}
	oidc, err := url.Parse(env("ACTIONS_ID_TOKEN_REQUEST_URL"))
	key := env("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if err != nil || oidc.Scheme != "https" || !strings.HasSuffix(oidc.Hostname(), ".actions.githubusercontent.com") || oidc.User != nil || key == "" {
		return errActions
	}
	query := oidc.Query()
	query.Set("audience", origin)
	oidc.RawQuery = query.Encode()
	var auth struct{ Value string }
	if requestJSON(ctx, c, oidc.String(), key, nil, &auth) != nil || auth.Value == "" {
		return errActions
	}
	var session struct {
		Token string
		Job   Job
	}
	if requestJSON(ctx, c, origin+"/v1/worker-sessions/exchange", "", map[string]string{"job_id": id, "token": auth.Value}, &session) != nil || session.Token == "" {
		return errActions
	}
	j := session.Job
	image := env("CIPHERMEND_IMAGE")
	if j.Runtime == "python" {
		image = env("CIPHERMEND_PYTHON_IMAGE")
	} else if j.Runtime != "" {
		image = env("CIPHERMEND_JS_IMAGE")
	}
	if !j.valid() || j.ID != id || j.SourceSHA != env("GITHUB_SHA") || strconv.FormatInt(j.RepoID, 10) != env("GITHUB_REPOSITORY_ID") || j.Image != image {
		return errContract
	}
	endpoint := origin + "/v1/jobs/" + id
	body, err := request(ctx, c, endpoint+"/source", session.Token, nil)
	if err != nil {
		return err
	}
	src, err := archiveSource(body)
	body.Close()
	var result Result
	if err != nil {
		result = failure(j, err)
	} else {
		result, err = validate(ctx, src, j, run)
	}
	if requestJSON(ctx, c, endpoint+"/results", session.Token, result, nil) != nil {
		return errActions
	}
	return err
}
