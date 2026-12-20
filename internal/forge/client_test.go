package forge

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	baseSHA  = "1111111111111111111111111111111111111111"
	headSHA  = "2222222222222222222222222222222222222222"
	humanSHA = "3333333333333333333333333333333333333333"
	baseTree = "4444444444444444444444444444444444444444"
	headTree = "5555555555555555555555555555555555555555"
)

func verifyJWT(t *testing.T, key *rsa.PublicKey, token string) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Error("missing app JWT")
		return
	}
	claims, _ := base64.RawURLEncoding.DecodeString(parts[1])
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	hash := sha256.Sum256([]byte(strings.Join(parts[:2], ".")))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], sig) != nil {
		t.Error("invalid JWT signature")
	}
	var q struct{ Iss, Iat, Exp int64 }
	now := time.Now().Unix()
	if json.Unmarshal(claims, &q) != nil || q.Iss != 7 || q.Iat > now || q.Exp <= now || q.Exp-q.Iat > 600 {
		t.Error("unexpected app claims")
	}
}

// Keep API contract tests hermetic, including on hosts that disallow sockets.
type mockTransport http.HandlerFunc

func (m mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer req.Body.Close()
	}
	rec := httptest.NewRecorder()
	m(rec, req.Clone(req.Context()))
	return rec.Result(), nil
}

func app(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	s := mockTransport(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-GitHub-Api-Version") != "2026-03-10" || r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Error("missing API pin or accept header")
		}
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Host == "codeload.github.com" {
			if token != "" {
				t.Fatal("forwarded installation token to signed download")
			}
			handler(w, r)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /app":
			verifyJWT(t, &key.PublicKey, token)
			fmt.Fprint(w, `{"slug":"crypto-check","id":7}`)
		case "POST /app/installations/15/access_tokens":
			verifyJWT(t, &key.PublicKey, token)
			var q struct {
				IDs         []int64 `json:"repository_ids"`
				Permissions map[string]string
			}
			if json.NewDecoder(r.Body).Decode(&q) != nil || len(q.IDs) != 1 || q.IDs[0] != 9 || len(q.Permissions) == 0 || q.Permissions["workflows"] != "" {
				t.Error("missing numeric scope or invalid grant")
			}
			scope, _ := json.Marshal(q.Permissions)
			json.NewEncoder(w).Encode(map[string]any{"token": base64.RawURLEncoding.EncodeToString(scope), "expires_at": time.Now().Add(time.Hour)})
		default:
			grant, err := base64.RawURLEncoding.DecodeString(token)
			if err != nil || len(grant) == 0 {
				t.Error("no installation token")
			}
			if r.URL.Path == "/repos/demo/sample" {
				fmt.Fprint(w, `{"id":9,"node_id":"repo-node","default_branch":"main","full_name":"demo/sample"}`)
				return
			}
			r.Header.Set("Scope", string(grant))
			r.URL.Path = strings.TrimPrefix(r.URL.Path, "/repos/demo/sample")
			handler(w, r)
		}
	})
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	client, err := New(7, encoded, "https://mock.invalid")
	if err != nil {
		t.Fatal(err)
	}
	client.http.Transport = s
	return client
}

func repo(t *testing.T, handler http.HandlerFunc) *Repo {
	t.Helper()
	r, err := app(t, handler).Installation(t.Context(), 15, 9, "demo/sample")
	if err != nil || r.DefaultBranch() != "main" {
		t.Fatal(err)
	}
	return r
}

func TestInstallationAndDispatch(t *testing.T) {
	r := repo(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /actions/workflows/run.yml/dispatches":
			var q struct {
				Ref    string
				Inputs map[string]string
			}
			if err := json.NewDecoder(r.Body).Decode(&q); err != nil || r.Header.Get("Scope") != `{"actions":"write"}` || q.Ref != "main" || q.Inputs["job"] != "a" {
				t.Error("dispatch contract")
			}
			fmt.Fprint(w, `{"workflow_run_id":734}`)
		case "POST /actions/workflows/old.yml/dispatches":
			w.WriteHeader(204)
		case "POST /check-runs":
			if r.Header.Get("Scope") != `{"checks":"write"}` {
				t.Error("bad checks grant")
			}
			w.Header().Set("Retry-After", "60")
			http.Error(w, "do not log private details", 429)
		default:
			t.Error("unexpected request", r.URL.Path)
		}
	})
	ctx := t.Context()
	if _, err := r.client.Installation(ctx, 15, 9, "demo/.."); err == nil {
		t.Error("accepted traversal")
	}
	id, err := r.Dispatch(ctx, ".github/workflows/run.yml", "main", map[string]string{"job": "a"})
	if err != nil || id != 734 {
		t.Fatal(id, err)
	}
	if _, err := r.Dispatch(ctx, "old.yml", "main", nil); err == nil {
		t.Fatal("accepted dispatch without run ID")
	}
	err = r.Check(ctx, baseSHA, "success", "summary")
	var e *APIError
	if !errors.As(err, &e) || e.Status != 429 || !e.RetryAt.After(time.Now()) || strings.Contains(e.Error(), "private") {
		t.Fatal(err)
	}
}

func archive(t *testing.T, hdr tar.Header, data []byte, count int) []byte {
	t.Helper()
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	tr := tar.NewWriter(gz)
	if err := tr.WriteHeader(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": baseSHA}}); err != nil {
		t.Fatal(err)
	}
	if hdr.Typeflag == tar.TypeReg {
		hdr.Size = int64(len(data))
	}
	for range count {
		if err := tr.WriteHeader(&hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Size > 0 {
			if _, err := tr.Write(data); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPinnedSnapshotAndConfig(t *testing.T) {
	cfg := []byte("version: 1\n")
	data := archive(t, tar.Header{Name: "repo-root/" + configPath, Typeflag: tar.TypeReg}, cfg, 1)
	r := repo(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host == "codeload.github.com" && r.URL.Path == "/download/"+baseSHA {
			w.Write(data)
			return
		}
		if r.Header.Get("Scope") != `{"contents":"read"}` {
			t.Error("read grant over-scoped")
		}
		switch r.URL.RequestURI() {
		case "/git/ref/heads/main":
			fmt.Fprintf(w, `{"ref":"refs/heads/main","object":{"sha":%q}}`, baseSHA)
		case "/git/commits/" + baseSHA:
			fmt.Fprintf(w, `{"sha":%q,"tree":{"sha":%q}}`, baseSHA, baseTree)
		case "/git/trees/" + baseTree + "?recursive=1":
			fmt.Fprintf(w, `{"sha":%q,"tree":[{"path":%q,"mode":"100644","type":"blob","sha":%q,"size":%d}]}`, baseTree, configPath, blobID(cfg), len(cfg))
		case "/tarball/" + baseSHA:
			http.Redirect(w, r, "https://codeload.github.com/download/"+baseSHA+"?signed=1", http.StatusFound)
		case "/git/blobs/" + blobID(cfg):
			fmt.Fprintf(w, `{"sha":%q,"encoding":"base64","content":%q}`, blobID(cfg), base64.StdEncoding.EncodeToString(cfg))
		default:
			t.Error("unexpected request", r.URL)
		}
	})
	dest := t.TempDir()
	got, err := r.ReadConfig(t.Context())
	if err != nil || !bytes.Equal(got, cfg) {
		t.Fatal("config", err)
	}
	sha, err := r.Snapshot(t.Context(), dest)
	if err != nil || sha != baseSHA {
		t.Fatal("snapshot", sha, err)
	}
	got, err = os.ReadFile(filepath.Join(dest, configPath))
	if err != nil || !bytes.Equal(got, cfg) {
		t.Fatal("workspace", err)
	}
}

func TestArchiveRejections(t *testing.T) {
	for _, tc := range []struct {
		name, entry string
		kind        byte
		count       int
	}{
		{"traversal", "repo/../outside", tar.TypeReg, 1},
		{"absolute", "repo//outside", tar.TypeReg, 1},
		{"git directory", "repo/.git/config", tar.TypeReg, 1},
		{"symlink", "repo/file", tar.TypeSymlink, 1},
		{"hardlink", "repo/file", tar.TypeLink, 1},
		{"duplicate", "repo/file", tar.TypeReg, 2},
		{"absent", "repo/file", tar.TypeReg, 0},
		{"substituted", "repo/file", tar.TypeReg, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := []byte("x")
			b := archive(t, tar.Header{Name: tc.entry, Typeflag: tc.kind}, data, tc.count)
			if tc.name == "substituted" {
				data = []byte("y")
			}
			dir := t.TempDir()
			files := map[string]entry{"file": {Size: 1, SHA: blobID(data)}}
			if err := extract(filepath.Join(dir, "dst"), bytes.NewReader(b), baseSHA, files); err == nil {
				t.Fatal("accepted invalid archive")
			}
			if _, err := os.Stat(filepath.Join(dir, "outside")); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("wrote outside workspace")
			}
		})
	}
}

func TestRedirectBlocked(t *testing.T) {
	r := repo(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://unrelated.invalid/?token=secret", 302)
	})
	_, err := r.Head(context.Background())
	if !status(err, 302) || strings.Contains(err.Error(), "secret") {
		t.Fatal(err)
	}
}
