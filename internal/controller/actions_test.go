package controller

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/worker"
	bolt "go.etcd.io/bbolt"
)

type actionsRemote struct {
	Remote
	javascript bool
}

func (actionsRemote) DefaultBranch() string { return "main" }
func (a actionsRemote) Dispatch(_ context.Context, workflow, ref string, inputs map[string]string) (int64, error) {
	want := map[string]string{"job_id": "action-job"}
	if a.javascript {
		want["javascript"] = "true"
	}
	if workflow != "ciphermend.yml" || ref != "main" || !reflect.DeepEqual(inputs, want) {
		return 0, errors.New("unexpected dispatch")
	}
	return 101, nil
}

type actionsReply struct {
	result worker.Result
	err    error
}
type actionsWorker struct {
	service *Service
	handler http.Handler
	job     worker.Job
	done    chan actionsReply
}

func actionsStart(t *testing.T) *actionsWorker {
	return actionsStartJob(t, "go")
}
func actionsStartJob(t *testing.T, language string) *actionsWorker {
	t.Helper()
	db, err := bolt.Open(filepath.Join(t.TempDir(), "test.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	source := t.TempDir()
	if err := os.WriteFile(filepath.Join(source, "go.mod"), []byte("module example.org/fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	st := State{ID: 42, Name: "org/adopter", Installation: 18, Running: true, Fence: 7, SHA: strings.Repeat("a", 40)}
	if err := db.Update(func(tx *bolt.Tx) error { return write(tx, st) }); err != nil {
		t.Fatal(err)
	}
	settings := Settings{BaseURL: "https://controller.example.org", Workflow: "org/worker/.github/workflows/worker.yml@" + strings.Repeat("b", 40)}
	s := &Service{C: settings, DB: db}
	want := worker.Identity{
		SourceSHA: st.SHA, RepoID: st.ID, RunID: 101, Audience: settings.BaseURL,
		Caller: st.Name + "/.github/workflows/ciphermend.yml", Ref: "refs/heads/main", WorkflowRef: settings.Workflow,
	}
	s.Verify = func(_ context.Context, token string, got worker.Identity) error {
		if got != want || token != "trusted-oidc" {
			return errors.New("wrong identity")
		}
		return nil
	}
	job := worker.Job{
		ID: "action-job", RepoID: st.ID, SourceSHA: st.SHA, Digest: strings.Repeat("c", 64),
		Image:  "golang@sha256:" + strings.Repeat("d", 64),
		Module: "example.org/unit", From: "v1.0.0", Version: "v1.0.1",
		Files: map[string][]byte{"go.mod": []byte("module example.org/fixture\nrequire example.org/unit v1.0.1\n")},
	}
	if language == "javascript" || language == "typescript" {
		job.TypeScript = language == "typescript"
		job.Runtime = "both"
		job.Image = "js@sha256:" + strings.Repeat("a", 64)
		job.Module, job.From, job.Version = "crypto-js", "4.1.1", "4.2.0"
		job.Files = map[string][]byte{"package.json": []byte("{}"), "package-lock.json": []byte("{}")}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan actionsReply, 1)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		r, err := s.dispatch(ctx, actionsRemote{javascript: job.Runtime != ""}, source, job, &st)
		done <- actionsReply{r, err}
	}()
	t.Cleanup(func() { cancel(); <-stopped })
	for s.session(job.ID) == nil {
		select {
		case <-ctx.Done():
			t.Fatal("dispatch never became active")
		case premature := <-done:
			t.Fatalf("dispatch exited early: %v", premature.err)
		case <-time.After(time.Millisecond):
		}
	}
	return &actionsWorker{s, s.Handler(), job, done}
}

func (a *actionsWorker) call(method, endpoint, token string, body any) *httptest.ResponseRecorder {
	payload, _ := json.Marshal(body)
	req := httptest.NewRequest(method, "https://controller.example.org/v1/"+endpoint, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	a.handler.ServeHTTP(w, req)
	return w
}
func (a *actionsWorker) exchange(token string) *httptest.ResponseRecorder {
	return a.call("POST", "worker-sessions/exchange", "", map[string]string{"job_id": a.job.ID, "token": token})
}

func TestActionsExchangeSourceResult(t *testing.T) {
	a := actionsStart(t)
	if a.exchange("foreign").Code != 403 || a.call("GET", "jobs/action-job/source", "", nil).Code != 403 {
		t.Fatal("unauthorized access")
	}
	// Only one request can consume the dispatched identity.
	replies := make(chan *httptest.ResponseRecorder, 2)
	for range 2 {
		go func() { replies <- a.exchange("trusted-oidc") }()
	}
	ok, conflict := <-replies, <-replies
	if ok.Code != 200 {
		ok, conflict = conflict, ok
	}
	if ok.Code != 200 || conflict.Code != 409 {
		t.Fatalf("exchange statuses %d and %d", ok.Code, conflict.Code)
	}
	var session struct {
		Token string
		Job   worker.Job
	}
	if json.Unmarshal(ok.Body.Bytes(), &session) != nil || session.Token == "" || !reflect.DeepEqual(session.Job, a.job) {
		t.Fatal("unexpected envelope")
	}
	token := session.Token
	if a.call("GET", "jobs/other/source", token, nil).Code != 403 || a.call("GET", "jobs/action-job/source", "foreign", nil).Code != 403 {
		t.Fatal("capability escaped job")
	}
	w := a.call("GET", "jobs/action-job/source", token, nil)
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("source download unavailable")
	}
	z, err := gzip.NewReader(w.Body)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	tr := tar.NewReader(z)
	h, err := tr.Next()
	if err != nil || h.Name != "go.mod" || h.Typeflag != tar.TypeReg {
		t.Fatal("bad source tar")
	}
	data, err := io.ReadAll(tr)
	if err != nil || string(data) != "module example.org/fixture\n" {
		t.Fatal("expected baseline source")
	}
	if _, err := tr.Next(); err != io.EOF {
		t.Fatal("unexpected files")
	}
	sample := worker.Sample{LatencyNS: 9, CPUMicrosec: 1, PeakBytes: 2, ArtifactBytes: 3}
	metrics := []worker.Sample{sample, sample, sample}
	result := worker.Result{
		JobID: a.job.ID, SourceSHA: a.job.SourceSHA, Digest: a.job.Digest, Passed: true, Resolved: true,
		Profile: worker.Profile, Toolchain: "go1.25.14", Files: a.job.Files, Baseline: metrics, Candidate: metrics,
	}
	post := func(r worker.Result) int { return a.call("POST", "jobs/action-job/results", token, r).Code }
	bad := result
	bad.Digest = "stale"
	if post(bad) != 422 {
		t.Fatal("stale result accepted")
	}
	bad = result
	bad.Files = map[string][]byte{"../outside": []byte("invalid")}
	if post(bad) != 422 {
		t.Fatal("unbound artifact accepted")
	}
	bad = result
	bad.Candidate = nil
	if post(bad) != 422 {
		t.Fatal("missing candidate measurements accepted")
	}
	if status := post(result); status != 202 {
		t.Fatalf("unexpected status %d", status)
	}
	final := <-a.done
	if final.err != nil || !reflect.DeepEqual(final.result, result) {
		t.Fatalf("dispatch did not receive exact result: %v", final.err)
	}
	if post(result) != 403 || a.exchange("trusted-oidc").Code != 403 {
		t.Fatal("retired job reused")
	}
}

func TestActionsJavaScriptEvidence(t *testing.T) {
	for _, language := range []string{"javascript", "typescript"} {
		t.Run(language, func(t *testing.T) {
			checkActionsJSEvidence(t, actionsStartJob(t, language))
		})
	}
}

func checkActionsJSEvidence(t *testing.T, a *actionsWorker) {
	t.Helper()
	var lease struct {
		Token string
		Job   worker.Job
	}
	if err := json.Unmarshal(a.exchange("trusted-oidc").Body.Bytes(), &lease); err != nil || lease.Token == "" || !reflect.DeepEqual(lease.Job, a.job) {
		t.Fatal("JS lease failed")
	}
	result, _ := passing(t.Context(), "", a.job)
	result.Profile = worker.JSProfile
	result.Runtime = "both"
	result.Runtimes = []string{"node"}
	result.Toolchain = "node26.15.0+chromium160.0.8195.19"
	if a.job.TypeScript {
		result.Compiler = testCompiler
	}
	post := func() int { return a.call("POST", "jobs/action-job/results", lease.Token, result).Code }
	if post() != 422 {
		t.Fatal("accepted only Node for a dual-runtime job")
	}
	result.Runtimes = append(result.Runtimes, "browser")
	if a.job.TypeScript {
		result.Compiler = ""
		if post() != 422 {
			t.Fatal("accepted a typed upgrade without compiler evidence")
		}
		result.Compiler = testCompiler
	}
	if post() != 202 {
		t.Fatal("rejected complete JS evidence")
	}
	if final := <-a.done; final.err != nil || !reflect.DeepEqual(final.result, result) {
		t.Fatal("lost JS evidence")
	}
}

func TestActionsRevocation(t *testing.T) {
	a := actionsStart(t)
	var session struct{ Token string }
	if json.Unmarshal(a.exchange("trusted-oidc").Body.Bytes(), &session) != nil || session.Token == "" {
		t.Fatal("initial exchange")
	}
	if err := a.service.update(a.job.RepoID, func(st *State) error { st.Fence++; return nil }); err != nil {
		t.Fatal(err)
	}
	if a.call("GET", "jobs/action-job/source", session.Token, nil).Code != 403 ||
		a.call("POST", "jobs/action-job/results", session.Token, nil).Code != 403 ||
		a.exchange("trusted-oidc").Code != 403 {
		t.Fatal("stale authority remained active")
	}
}
