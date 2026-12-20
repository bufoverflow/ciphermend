package forge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const validationCheck = "Ciphermend / validation"

// Check publishes a controller-supplied summary for one exact commit. The caller
// is responsible for deciding which information can be shown on GitHub.
func (r *Repo) Check(ctx context.Context, sha, conclusion, summary string) error {
	a, err := r.authorize(ctx, map[string]string{"checks": "write"})
	if err != nil {
		return err
	}
	_, err = a.check(ctx, 0, "Ciphermend", sha, conclusion, summary)
	return err
}

func (a *auth) check(ctx context.Context, id int64, name, sha, conclusion, summary string) (int64, error) {
	if !commitID.MatchString(sha) || summary == "" || len(summary) > 65535 {
		return 0, errors.New("invalid check inputs")
	}
	switch conclusion {
	case "success", "failure", "action_required", "neutral", "cancelled", "skipped", "timed_out":
	default:
		return 0, errors.New("invalid check conclusion")
	}
	req := map[string]any{"name": name, "status": "completed", "conclusion": conclusion, "output": map[string]string{"title": name, "summary": summary}}
	method, path := "POST", "/check-runs"
	if id == 0 {
		req["head_sha"] = sha
	} else {
		method, path = "PATCH", fmt.Sprintf("/check-runs/%d", id)
	}
	var result struct {
		ID                       int64
		App                      struct{ ID int64 }
		Head                     string `json:"head_sha"`
		Status, Conclusion, Name string
	}
	if err := a.rest(ctx, method, path, req, &result); err != nil {
		return 0, err
	}
	if result.ID <= 0 || id != 0 && result.ID != id || result.App.ID != a.client.appID || result.Name != name || result.Head != sha ||
		result.Status != "completed" || result.Conclusion != conclusion {
		return 0, errReply
	}
	return result.ID, nil
}

// Dispatch uses the run ID returned by the pinned API version. An ambiguous
// outcome must be reconciled by the controller before it retries the dispatch.
func (r *Repo) Dispatch(ctx context.Context, workflow, ref string, inputs map[string]string) (int64, error) {
	workflow = strings.TrimPrefix(workflow, ".github/workflows/")
	if !component(workflow) || ref == "" || len(inputs) > 25 {
		return 0, errors.New("invalid workflow request")
	}
	a, err := r.authorize(ctx, map[string]string{"actions": "write"})
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"ref": ref}
	if inputs != nil {
		payload["inputs"] = inputs
	}
	endpoint := r.client.base + "/repos/" + r.name + "/actions/workflows/" + workflow + "/dispatches"
	resp, err := r.client.request(ctx, "POST", endpoint, a.token, payload)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, apiError(resp)
	}
	var run struct {
		ID int64 `json:"workflow_run_id"`
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil || json.Unmarshal(b, &run) != nil || run.ID <= 0 {
		return 0, errReply
	}
	return run.ID, nil
}
