package forge

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha1" // Git blob object IDs, for interoperability with GitHub.
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
)

const (
	configPath      = ".github/ciphermend.yml"
	maxEntries      = 20_000
	maxBlob         = 16 << 20
	maxCompressed   = 64 << 20
	maxUncompressed = 256 << 20
)

type oid struct{ SHA string }
type commit struct {
	SHA     string
	Tree    oid
	Parents []oid
}

type entry struct {
	Path, Type, Mode, SHA string
	Size                  int64
}

type tree struct {
	parents []oid
	SHA     string
	Files   map[string]entry
}

func (r *Repo) reader(ctx context.Context) (*auth, error) {
	return r.authorize(ctx, map[string]string{"contents": "read"})
}

func (r *Repo) Head(ctx context.Context) (string, error) {
	a, err := r.reader(ctx)
	if err != nil {
		return "", err
	}
	return a.ref(ctx, r.branch)
}

func (a *auth) ref(ctx context.Context, branch string) (string, error) {
	var ref struct {
		Ref    string
		Object oid
	}
	if !fs.ValidPath(branch) || branch == "." {
		return "", errReply
	}
	parts := strings.Split(branch, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	if err := a.rest(ctx, "GET", "/git/ref/heads/"+strings.Join(parts, "/"), nil, &ref); err != nil {
		return "", err
	}
	if ref.Ref != "refs/heads/"+branch || !commitID.MatchString(ref.Object.SHA) {
		return "", errReply
	}
	return ref.Object.SHA, nil
}

func (a *auth) current(ctx context.Context, expected string) error {
	if err := a.identity(ctx); err != nil {
		return err
	}
	head, err := a.ref(ctx, a.branch)
	if err != nil {
		return err
	}
	if head != expected {
		return ErrStale
	}
	return nil
}

func validPath(p string) bool {
	if p == "." || !fs.ValidPath(p) || strings.ContainsAny(p, "\\:\x00\r\n") {
		return false
	}
	for _, part := range strings.Split(p, "/") {
		if strings.EqualFold(part, ".git") || strings.TrimRight(part, ". ") != part {
			return false
		}
	}
	return true
}

func (a *auth) commit(ctx context.Context, sha string) (commit, error) {
	var c commit
	if err := a.rest(ctx, "GET", "/git/commits/"+sha, nil, &c); err != nil {
		return c, err
	}
	if c.SHA != sha || !commitID.MatchString(c.Tree.SHA) {
		return c, errReply
	}
	return c, nil
}

// Load a complete manifest. An exported archive alone is insufficient since
// .gitattributes can omit or substitute content in a git archive.
func (a *auth) manifest(ctx context.Context, sha string) (*tree, error) {
	c, err := a.commit(ctx, sha)
	if err != nil {
		return nil, err
	}
	var result struct {
		SHA       string
		Truncated bool
		Tree      []entry
	}
	if err := a.rest(ctx, "GET", "/git/trees/"+c.Tree.SHA+"?recursive=1", nil, &result); err != nil {
		return nil, err
	}
	if result.SHA != c.Tree.SHA || result.Tree == nil {
		return nil, errReply
	}
	if result.Truncated || len(result.Tree) > maxEntries {
		return nil, ErrUnsupported
	}
	t := &tree{parents: c.Parents, SHA: result.SHA, Files: map[string]entry{}}
	var total int64
	seen := map[string]bool{}
	for _, e := range result.Tree {
		fold := strings.ToLower(e.Path)
		if !validPath(e.Path) || seen[fold] || !commitID.MatchString(e.SHA) {
			return nil, ErrUnsupported
		}
		seen[fold] = true
		if e.Type == "tree" && e.Mode == "040000" {
			continue
		}
		if e.Type != "blob" || (e.Mode != "100644" && e.Mode != "100755") || e.Size < 0 || e.Size > maxBlob {
			return nil, ErrUnsupported
		}
		total += e.Size
		if total > maxUncompressed {
			return nil, ErrUnsupported
		}
		t.Files[e.Path] = e
	}
	return t, nil
}

func blobID(b []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ReadConfig reads the exact default-branch blob. An absent file returns nil, nil.
func (r *Repo) ReadConfig(ctx context.Context) ([]byte, error) {
	a, err := r.reader(ctx)
	if err != nil {
		return nil, err
	}
	sha, err := a.ref(ctx, r.branch)
	if err != nil {
		return nil, err
	}
	t, err := a.manifest(ctx, sha)
	if err != nil {
		return nil, err
	}
	e, ok := t.Files[configPath]
	if !ok {
		return nil, nil
	}
	if e.Size > 1<<20 {
		return nil, ErrUnsupported
	}
	var blob struct{ SHA, Encoding, Content string }
	if err := a.rest(ctx, "GET", "/git/blobs/"+e.SHA, nil, &blob); err != nil {
		return nil, err
	}
	data, err := base64.StdEncoding.DecodeString(blob.Content)
	if err != nil || blob.SHA != e.SHA || blob.Encoding != "base64" || blobID(data) != e.SHA {
		return nil, errReply
	}
	return data, nil
}

// Snapshot materializes regular files under an empty controller workspace.
// Callers must discard the workspace on any error.
func (r *Repo) Snapshot(ctx context.Context, dest string) (string, error) {
	a, err := r.reader(ctx)
	if err != nil {
		return "", err
	}
	sha, err := a.ref(ctx, r.branch)
	if err != nil {
		return "", err
	}
	t, err := a.manifest(ctx, sha)
	if err != nil {
		return "", err
	}
	target := r.client.base + "/repos/" + r.name + "/tarball/" + sha
	resp, err := r.client.request(ctx, "GET", target, a.token, nil)
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusFound {
		loc, err := resp.Location()
		resp.Body.Close()
		if err != nil || loc.User != nil || loc.Scheme != "https" || loc.Host != "codeload.github.com" {
			return "", errReply
		}
		// Never forward installation credentials to the signed download URL.
		resp, err = r.client.request(ctx, "GET", loc.String(), "", nil)
		if err != nil {
			return "", err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", apiError(resp)
	}
	if resp.ContentLength > maxCompressed {
		return "", ErrUnsupported
	}
	if err := extract(dest, resp.Body, sha, t.Files); err != nil {
		return "", err
	}
	return sha, nil
}

func extract(dest string, body io.Reader, sha string, files map[string]entry) error {
	if err := os.MkdirAll(dest, 0700); err != nil {
		return err
	}
	if info, err := os.Lstat(dest); err != nil || !info.IsDir() {
		return ErrUnsupported
	}
	if contents, err := os.ReadDir(dest); err != nil || len(contents) > 0 {
		return ErrUnsupported
	}
	root, err := os.OpenRoot(dest)
	if err != nil {
		return err
	}
	defer root.Close()
	compressed := &io.LimitedReader{R: body, N: maxCompressed + 1}
	gz, err := gzip.NewReader(compressed)
	if err != nil {
		return ErrUnsupported
	}
	defer gz.Close()
	plain := &io.LimitedReader{R: gz, N: maxUncompressed + 1}
	tr := tar.NewReader(plain)
	var prefix string
	seen := map[string]bool{}
	for count := 0; ; count++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil || count > maxEntries+1 || h.Size < 0 || h.Size > maxBlob {
			return ErrUnsupported
		}
		// git archive may prefix the root directory with the commit in a
		// global PAX comment. This is metadata, never an extracted file.
		if count == 0 && h.Typeflag == tar.TypeXGlobalHeader && h.PAXRecords["comment"] == sha {
			continue
		}
		dir, p, ok := strings.Cut(h.Name, "/")
		if !ok || !validPath(dir) || prefix != "" && dir != prefix {
			return ErrUnsupported
		}
		prefix = dir
		if h.Typeflag == tar.TypeDir {
			if p != "" && !validPath(strings.TrimSuffix(p, "/")) {
				return ErrUnsupported
			}
			continue
		}
		e, ok := files[p]
		if h.Typeflag != tar.TypeReg || !ok || seen[p] || !validPath(p) || h.Size != e.Size {
			return ErrUnsupported
		}
		b, err := io.ReadAll(tr)
		if err != nil || blobID(b) != e.SHA {
			return ErrUnsupported
		}
		seen[p] = true
		if err := root.MkdirAll(path.Dir(p), 0700); err != nil {
			return ErrUnsupported
		}
		mode := fs.FileMode(0600)
		if e.Mode == "100755" {
			mode = 0700
		}
		f, err := root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return ErrUnsupported
		}
		_, writeErr := f.Write(b)
		if err := f.Close(); err != nil || writeErr != nil {
			return ErrUnsupported
		}
	}
	// Force the gzip checksum to be read, including after the tar terminator.
	if _, err := io.Copy(io.Discard, plain); err != nil || compressed.N == 0 || plain.N == 0 || len(seen) != len(files) {
		return ErrUnsupported
	}
	return nil
}
