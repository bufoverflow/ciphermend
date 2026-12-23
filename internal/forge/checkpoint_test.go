package forge

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"testing"
)

const checkpointRef = "refs/heads/ciphermend-state-v1"

func TestCheckpointRead(t *testing.T) {
	data := []byte{255, 0, 193, 1}
	sha := blobID(data)
	content := base64.StdEncoding.EncodeToString(data)
	for _, scenario := range []string{
		"missing", "valid", "forbidden", "missing-commit", "missing-blob", "wrong-file", "extra-file", "executable",
		"oversize", "empty", "wrong-size", "wrong-id", "wrong-content", "wrong-encoding", "malformed",
	} {
		t.Run(scenario, func(t *testing.T) {
			r := actionsRepo(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.Method + " " + r.URL.RequestURI() {
				case "GET /git/ref/heads/ciphermend-state-v1":
					switch scenario {
					case "missing":
						w.WriteHeader(404)
					case "forbidden":
						w.WriteHeader(403)
					default:
						fmt.Fprintf(w, `{"ref":%q,"object":{"sha":%q}}`, checkpointRef, headSHA)
					}
				case "GET /git/commits/" + headSHA:
					if scenario == "missing-commit" {
						w.WriteHeader(404)
						return
					}
					fmt.Fprintf(w, `{"sha":%q,"tree":{"sha":%q}}`, headSHA, headTree)
				case "GET /git/trees/" + headTree + "?recursive=1":
					files := []entry{{Path: "checkpoint.enc", SHA: sha, Mode: "100644", Size: int64(len(data)), Type: "blob"}}
					switch scenario {
					case "wrong-file":
						files[0].Path = "other"
					case "extra-file":
						files = append(files, entry{Path: "other", SHA: humanSHA, Mode: "100644", Size: 1, Type: "blob"})
					case "executable":
						files[0].Mode = "100755"
					case "oversize":
						files[0].Size = MaxCheckpoint + 1
					case "empty":
						files[0].Size = 0
					case "wrong-size":
						files[0].Size++
					}
					json.NewEncoder(w).Encode(map[string]any{"sha": headTree, "tree": files})
				case "GET /git/blobs/" + sha:
					id, encoded, encoding := sha, content, "base64"
					switch scenario {
					case "valid", "wrong-size":
					case "missing-blob":
						w.WriteHeader(404)
						return
					case "wrong-id":
						id = humanSHA
					case "wrong-content":
						encoded = "AAAAAA=="
					case "wrong-encoding":
						encoding = "text"
					case "malformed":
						encoded = "!"
					default:
						t.Fatal("unexpected blob fetch")
					}
					fmt.Fprintf(w, `{"sha":%q,"content":%q,"encoding":%q}`, id, encoded, encoding)
				default:
					t.Fatal("unexpected request", r.Method, r.URL)
				}
			})
			cp, err := r.ReadCheckpoint(t.Context())
			head, actual := cp.Head, cp.Data
			switch scenario {
			case "valid":
				if err != nil || head != headSHA || !bytes.Equal(actual, data) {
					t.Fatal("failed to restore checkpoint", err)
				}
			case "missing":
				if err != nil || head != "" || actual != nil {
					t.Fatal("failed first initialization", err)
				}
			default:
				if err == nil || head != "" || actual != nil {
					t.Fatal("returned state or reset ledger on error")
				}
			}
		})
	}
}

func TestCheckpointSave(t *testing.T) {
	data := []byte{0, 255, 56, 255}
	for _, scenario := range []string{"initialize", "advance", "stale", "race", "wrong-blob", "wrong-ref"} {
		t.Run(scenario, func(t *testing.T) {
			parent := baseSHA
			parents := []any{baseSHA}
			if scenario == "initialize" {
				parent = ""
				parents = []any{}
			}
			updates := 0
			r := actionsRepo(t, func(w http.ResponseWriter, r *http.Request) {
				body := func(expected map[string]any) {
					t.Helper()
					var got map[string]any
					if json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, expected) {
						t.Fatal("unsafe checkpoint request", r.URL.Path)
					}
				}
				switch r.Method + " " + r.URL.Path {
				case "POST /git/blobs":
					body(map[string]any{"content": base64.StdEncoding.EncodeToString(data), "encoding": "base64"})
					id := blobID(data)
					if scenario == "wrong-blob" {
						id = humanSHA
					}
					fmt.Fprintf(w, `{"sha":%q}`, id)
				case "POST /git/trees":
					// No base_tree or source files may appear on the state branch.
					body(map[string]any{"tree": []any{map[string]any{"path": "checkpoint.enc", "sha": blobID(data), "mode": "100644", "type": "blob"}}})
					fmt.Fprintf(w, `{"sha":%q}`, headTree)
				case "POST /git/commits":
					body(map[string]any{"parents": parents, "message": "Checkpoint Ciphermend review", "tree": headTree})
					fmt.Fprintf(w, `{"sha":%q}`, headSHA)
				case "GET /git/ref/heads/ciphermend-state-v1":
					ref := parent
					if scenario == "stale" {
						ref = humanSHA
					}
					fmt.Fprintf(w, `{"ref":%q,"object":{"sha":%q}}`, checkpointRef, ref)
				case "POST /git/refs", "PATCH /git/refs/heads/ciphermend-state-v1":
					updates++
					if parent == "" {
						if r.Method != "POST" {
							t.Error("missing create condition")
						}
						body(map[string]any{"ref": checkpointRef, "sha": headSHA})
					} else {
						if r.Method != "PATCH" {
							t.Error("missing fast-forward update")
						}
						body(map[string]any{"force": false, "sha": headSHA})
					}
					if scenario == "race" {
						w.WriteHeader(422)
						return
					}
					target := checkpointRef
					if scenario == "wrong-ref" {
						target = "refs/heads/main"
					}
					fmt.Fprintf(w, `{"ref":%q,"object":{"sha":%q}}`, target, headSHA)
				default:
					t.Fatal("unexpected request", r.Method, r.URL)
				}
			})
			head, err := r.SaveCheckpoint(t.Context(), parent, data)
			switch scenario {
			case "initialize", "advance":
				if err != nil || head != headSHA || updates != 1 {
					t.Fatal("checkpoint save failed", err)
				}
			case "stale", "wrong-blob":
				if err == nil || head != "" || updates != 0 {
					t.Fatal("unsafe checkpoint update")
				}
			default:
				if err == nil || head != "" || updates != 1 {
					t.Fatal("failed update was retried or accepted")
				}
			}
		})
	}
}

func TestCheckpointGuardrails(t *testing.T) {
	unexpected := func(_ http.ResponseWriter, _ *http.Request) { t.Fatal("unexpected request") }
	r := actionsRepo(t, unexpected)
	for _, bad := range []struct {
		parent string
		data   []byte
	}{{"bad", []byte{1}}, {"", nil}, {"", make([]byte, MaxCheckpoint+1)}} {
		if _, err := r.SaveCheckpoint(t.Context(), bad.parent, bad.data); err == nil {
			t.Fatal("accepted malformed checkpoint")
		}
	}
	r.branch = stateBranch
	for _, r := range []*Repo{r, repo(t, unexpected)} {
		if _, err := r.ReadCheckpoint(t.Context()); !errors.Is(err, ErrStale) {
			t.Fatal("unsafe read", err)
		}
		if _, err := r.SaveCheckpoint(t.Context(), "", []byte{1}); !errors.Is(err, ErrStale) {
			t.Fatal("unsafe write", err)
		}
	}
}
