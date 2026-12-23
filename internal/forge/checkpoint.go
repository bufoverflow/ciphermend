package forge

import (
	"context"
	"encoding/base64"
	"errors"
)

// A separate orphan branch holds only encrypted checkpoints. Normal source
// commits and workflows are never copied onto it. Updates must fast-forward
// from the exact commit read by this job, including across job retries.
const stateBranch = "ciphermend-state-v1"
const stateFile = "checkpoint.enc"
const MaxCheckpoint = 8 << 20

func (r *Repo) checkpointAuth(ctx context.Context) (*auth, error) {
	if r.client.actions == nil || r.branch == stateBranch {
		return nil, ErrStale
	}
	return r.authorize(ctx, map[string]string{"contents": "write"})
}

// Checkpoint binds the encrypted payload to its immediate predecessor.
type Checkpoint struct {
	Head, Parent string
	Data         []byte
}

// ReadCheckpoint only treats a missing ref as uninitialized. Missing blobs,
// malformed trees and permission failures must never reset the ledger.
func (r *Repo) ReadCheckpoint(ctx context.Context) (Checkpoint, error) {
	a, err := r.checkpointAuth(ctx)
	if err != nil {
		return Checkpoint{}, err
	}
	sha, err := a.ref(ctx, stateBranch)
	if status(err, 404) {
		return Checkpoint{}, nil
	}
	if err != nil {
		return Checkpoint{}, err
	}
	t, err := a.manifest(ctx, sha)
	if err != nil {
		return Checkpoint{}, err
	}
	e, ok := t.Files[stateFile]
	if !ok || len(t.Files) != 1 || e.Mode != "100644" || e.Size <= 0 || e.Size > MaxCheckpoint {
		return Checkpoint{}, ErrUnsupported
	}
	var blob struct{ SHA, Encoding, Content string }
	if err = a.rest(ctx, "GET", "/git/blobs/"+e.SHA, nil, &blob); err != nil {
		return Checkpoint{}, err
	}
	b, err := base64.StdEncoding.DecodeString(blob.Content)
	if err != nil || blob.SHA != e.SHA || blob.Encoding != "base64" || blobID(b) != e.SHA || int64(len(b)) != e.Size {
		return Checkpoint{}, errReply
	}
	cp := Checkpoint{Head: sha, Data: b}
	if len(t.parents) > 1 {
		return Checkpoint{}, errReply
	}
	if len(t.parents) == 1 {
		cp.Parent = t.parents[0].SHA
		if !commitID.MatchString(cp.Parent) {
			return Checkpoint{}, errReply
		}
	}
	return cp, nil
}

func (r *Repo) SaveCheckpoint(ctx context.Context, parent string, data []byte) (string, error) {
	if len(data) == 0 || len(data) > MaxCheckpoint || (parent != "" && !commitID.MatchString(parent)) {
		return "", errors.New("invalid encrypted checkpoint size or parent")
	}
	a, err := r.checkpointAuth(ctx)
	if err != nil {
		return "", err
	}
	var blob, tree, commit oid
	if err = a.rest(ctx, "POST", "/git/blobs", map[string]string{"content": base64.StdEncoding.EncodeToString(data), "encoding": "base64"}, &blob); err != nil {
		return "", err
	}
	if blob.SHA != blobID(data) {
		return "", errReply
	}
	file := map[string]string{"path": stateFile, "type": "blob", "mode": "100644", "sha": blob.SHA}
	if err = a.rest(ctx, "POST", "/git/trees", map[string]any{"tree": []any{file}}, &tree); err != nil {
		return "", err
	}
	if !commitID.MatchString(tree.SHA) {
		return "", errReply
	}
	parents := []string{}
	if parent != "" {
		parents = append(parents, parent)
	}
	if err = a.rest(ctx, "POST", "/git/commits", map[string]any{"tree": tree.SHA, "message": "Checkpoint Ciphermend review", "parents": parents}, &commit); err != nil {
		return "", err
	}
	if !commitID.MatchString(commit.SHA) {
		return "", errReply
	}
	ref := "refs/heads/" + stateBranch
	var result struct {
		Ref    string
		Object oid
	}
	if parent == "" {
		err = a.rest(ctx, "POST", "/git/refs", map[string]string{"sha": commit.SHA, "ref": ref}, &result)
	} else {
		current, e := a.ref(ctx, stateBranch)
		if e != nil {
			return "", e
		}
		if current != parent {
			return "", ErrStale
		}
		err = a.rest(ctx, "PATCH", "/git/refs/heads/"+stateBranch, map[string]any{"sha": commit.SHA, "force": false}, &result)
	}
	if err != nil {
		return "", err
	}
	if result.Ref != ref || result.Object.SHA != commit.SHA {
		return "", errReply
	}
	return commit.SHA, nil
}
