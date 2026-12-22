package controller

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type session struct {
	mu       sync.Mutex
	want     worker.Identity
	job      worker.Job
	fence    uint64
	token    string
	archive  []byte
	done     chan worker.Result
	accepted bool
	expiry   time.Time
}

func source(root string) ([]byte, error) {
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var b bytes.Buffer
	zip := gzip.NewWriter(&b)
	tw := tar.NewWriter(zip)
	var size int64
	n := 0
	err = fs.WalkDir(dir.FS(), ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		size += info.Size()
		n++
		if size > 64<<20 || info.Size() > 8<<20 || n > 20000 || !info.Mode().IsRegular() {
			return errors.New("unsupported worker source")
		}
		f, e := dir.Open(path)
		if e != nil {
			return e
		}
		defer f.Close()
		if e = tw.WriteHeader(&tar.Header{Name: path, Mode: 0600, Size: info.Size()}); e != nil {
			return e
		}
		_, e = io.CopyN(tw, f, info.Size())
		return e
	})
	if err != nil {
		return nil, err
	}
	if err = tw.Close(); err != nil {
		return nil, err
	}
	if err = zip.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
func (s *Service) dispatch(ctx context.Context, repo Remote, root string, job worker.Job, st *State) (worker.Result, error) {
	var zero worker.Result
	body, err := source(root)
	if err != nil {
		return zero, err
	}
	const filename = "ciphermend.yml"
	inputs := map[string]string{"job_id": job.ID}
	if job.Runtime == "python" {
		inputs["python"] = "true"
	} else if job.Runtime != "" {
		inputs["javascript"] = "true"
	}
	runID, err := repo.Dispatch(ctx, filename, repo.DefaultBranch(), inputs)
	if err != nil {
		return zero, err
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Minute)
	defer cancel()
	end, _ := ctx.Deadline()
	q := &session{archive: body, job: job, fence: st.Fence, done: make(chan worker.Result, 1), expiry: end, want: worker.Identity{
		RunID: runID, RepoID: job.RepoID, Audience: s.C.BaseURL, WorkflowRef: s.C.Workflow, SourceSHA: job.SourceSHA, Ref: "refs/heads/" + repo.DefaultBranch(), Caller: st.Name + "/.github/workflows/" + filename,
	}}
	s.jobs.Store(job.ID, q)
	defer s.jobs.Delete(job.ID)
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case result := <-q.done:
		if !s.live(st) {
			return zero, errRevoked
		}
		return result, nil
	}
}
func (s *Service) session(id string) *session {
	raw, ok := s.jobs.Load(id)
	if !ok {
		return nil
	}
	q := raw.(*session)
	if time.Now().After(q.expiry) || !s.live(&State{ID: q.job.RepoID, Fence: q.fence}) {
		return nil
	}
	return q
}
func (s *Service) exchange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID    string `json:"job_id"`
		Token string `json:"token"`
	}
	if !decode(w, r, 40<<10, &req) {
		return
	}
	q := s.session(req.ID)
	if q == nil || s.Verify(r.Context(), req.Token, q.want) != nil {
		fail(w, 403, "identity_rejected")
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.token != "" || s.session(req.ID) != q {
		fail(w, 409, "lease_lost")
		return
	}
	q.token = repair.ID() + repair.ID()
	respond(w, 200, map[string]any{"token": q.token, "job": q.job})
}
func (s *Service) job(w http.ResponseWriter, r *http.Request) {
	q := s.session(r.PathValue("job"))
	if q == nil {
		fail(w, 403, "lease_lost")
		return
	}
	q.mu.Lock()
	ok := authorized(r, q.token)
	q.mu.Unlock()
	if !ok {
		fail(w, 403, "lease_lost")
		return
	}
	switch r.PathValue("operation") {
	case "source":
		if r.Method != "GET" {
			fail(w, 405, "method")
			return
		}
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(q.archive)
	case "results":
		if r.Method != "POST" {
			fail(w, 405, "method")
			return
		}
		var result worker.Result
		if !decode(w, r, 4<<20, &result) {
			return
		}
		if result.JobID != q.job.ID || result.Digest != q.job.Digest || result.SourceSHA != q.job.SourceSHA || result.Passed && worker.CheckResult(q.job, result) != nil {
			fail(w, 422, "invalid_result")
			return
		}
		if !result.Passed {
			result = worker.Result{JobID: q.job.ID, Digest: q.job.Digest, SourceSHA: q.job.SourceSHA, Profile: q.job.Profile(), Runtime: q.job.Runtime, Summary: "Actions validation did not pass"}
		}
		q.mu.Lock()
		defer q.mu.Unlock()
		if q.accepted || s.session(q.job.ID) != q {
			fail(w, 409, "lease_lost")
			return
		}
		q.accepted = true
		q.done <- result
		respond(w, 202, map[string]bool{"accepted": true})
	default:
		fail(w, 404, "unknown_operation")
	}
}
