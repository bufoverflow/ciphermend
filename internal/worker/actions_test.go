package worker

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"
)

type transport func(*http.Request) *http.Response

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }
func response(b []byte) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), Header: make(http.Header)}
}

func TestOIDC(t *testing.T) {
	now := time.Now()
	source, pin := strings.Repeat("a", 40), strings.Repeat("c", 40)
	id := Identity{
		RepoID: 42, RunID: 101, Audience: "https://controller.example.org",
		SourceSHA: source, Ref: "refs/heads/main",
		WorkflowRef: "org/operator/.github/workflows/worker.yml@" + pin,
		Caller:      "org/repo/.github/workflows/ciphermend.yml",
	}
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	jwks := []byte(fmt.Sprintf(`{"keys":[{"kty":"RSA","alg":"RS256","use":"sig","kid":"fixture","e":"AQAB","n":"%s"}]}`, enc(k.N.Bytes())))
	c := client()
	c.Transport = transport(func(r *http.Request) *http.Response {
		if r.URL.String() != issuer+"/.well-known/jwks" || r.Header.Get("Authorization") != "" {
			t.Fatal("JWKS request escaped issuer")
		}
		return response(jwks)
	})
	body := map[string]any{
		"iss": issuer, "sub": "repo:org/repo:ref:refs/heads/main", "aud": id.Audience,
		"repository_id": "42", "repository": "org/repo", "repository_owner_id": "99", "run_id": "101", "run_attempt": "1",
		"workflow_ref": id.Caller + "@" + id.Ref, "workflow_sha": source, "job_workflow_ref": id.WorkflowRef, "job_workflow_sha": pin,
		"event_name": "workflow_dispatch", "runner_environment": "github-hosted", "ref": id.Ref, "sha": source,
		"iat": now.Unix(), "nbf": now.Unix() - 5, "exp": now.Unix() + 300,
	}
	sign := func(payload map[string]any) string {
		b, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		unsigned := enc([]byte(`{"alg":"RS256","typ":"JWT","kid":"fixture"}`)) + "." + enc(b)
		digest := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned + "." + enc(sig)
	}
	check := func(raw string) error { return verifyOIDC(context.Background(), raw, id, c, now) }
	if err := check(sign(body)); err != nil {
		t.Fatalf("valid claims: %v", err)
	}
	body["sub"] = "repo:org@99/repo@42:ref:refs/heads/main"
	if err := check(sign(body)); err != nil {
		t.Fatalf("immutable subject: %v", err)
	}
	for name, wrong := range map[string]any{
		"iss": "https://wrong.example", "aud": "https://other.example", "sub": "repo:other/repo:ref:refs/heads/main",
		"repository_id": "43", "repository": "other/repo", "run_id": "102", "run_attempt": "2", "repository_owner_id": "43",
		"workflow_ref": "other@" + id.Ref, "workflow_sha": pin, "job_workflow_ref": id.WorkflowRef + "2", "job_workflow_sha": source,
		"event_name": "pull_request", "runner_environment": "self-hosted", "ref": "refs/heads/feature", "sha": pin,
		"iat": now.Unix() + 1, "exp": now.Unix(), "nbf": now.Unix() + 1,
	} {
		changed := maps.Clone(body)
		changed[name] = wrong
		if check(sign(changed)) == nil {
			t.Errorf("accepted incorrect %s", name)
		}
	}
	raw := sign(body)
	parts := strings.Split(raw, ".")
	parts[2] = enc(make([]byte, k.Size()))
	if check(strings.Join(parts, ".")) == nil || check("malformed") == nil {
		t.Error("accepted invalid signature")
	}
	id.WorkflowRef = "org/operator/.github/workflows/worker.yml@main"
	body["job_workflow_ref"], body["job_workflow_sha"] = id.WorkflowRef, "main"
	if check(sign(body)) == nil {
		t.Error("accepted mutable workflow pin")
	}
}

func TestActionsParity(t *testing.T) {
	src, j := fixture()
	t.Run("Go", func(t *testing.T) { actionsParity(t, src, j, simulated) })
	t.Run("JavaScript", func(t *testing.T) {
		src, j := jsFixture()
		actionsParity(t, src, j, jsSimulated)
	})
	t.Run("Python", func(t *testing.T) {
		src, j := pythonFixture()
		actionsParity(t, src, j, pythonSimulated)
	})
}

func actionsParity(t *testing.T, src snapshot, j Job, run executor) {
	plain, err := src.encode()
	if err != nil {
		t.Fatal(err)
	}
	tarball := gzipBytes(t, plain)
	env := map[string]string{
		"CIPHERMEND_URL":                 "https://controller.example.org",
		"CIPHERMEND_JOB_ID":              j.ID,
		"ACTIONS_ID_TOKEN_REQUEST_URL":   "https://pipelines.actions.githubusercontent.com/token?api-version=1",
		"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner",
		"GITHUB_SHA":                     j.SourceSHA, "GITHUB_REPOSITORY_ID": "42",
	}
	imageKey := "CIPHERMEND_IMAGE"
	if j.Runtime == "python" {
		imageKey = "CIPHERMEND_PYTHON_IMAGE"
	} else if j.Runtime != "" {
		imageKey = "CIPHERMEND_JS_IMAGE"
	}
	env[imageKey] = j.Image
	get := func(key string) string { return env[key] }
	c := client()
	var calls int
	var posted Result
	c.Transport = transport(func(r *http.Request) *http.Response {
		calls++
		auth := r.Header.Get("Authorization")
		if calls > 1 && r.URL.Host != "controller.example.org" {
			t.Fatal("controller request escaped trusted origin")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /token":
			if r.URL.Query().Get("audience") != get("CIPHERMEND_URL") || r.URL.Query().Get("api-version") != "1" || auth != "Bearer runner" {
				t.Fatal("OIDC request")
			}
			return response([]byte(`{"value":"oidc"}`))
		case "POST /v1/worker-sessions/exchange":
			var exchange map[string]string
			if auth != "" || json.NewDecoder(r.Body).Decode(&exchange) != nil || exchange["job_id"] != j.ID || exchange["token"] != "oidc" {
				t.Fatal("exchange")
			}
			data, _ := json.Marshal(map[string]any{"job": j, "token": "session"})
			return response(data)
		case "GET /v1/jobs/demo/source":
			if auth != "Bearer session" {
				t.Fatal("source authorization")
			}
			return response(tarball)
		case "POST /v1/jobs/demo/results":
			if auth != "Bearer session" || json.NewDecoder(r.Body).Decode(&posted) != nil {
				t.Fatal("result authorization")
			}
			return response(nil)
		default:
			t.Fatal("unexpected request")
			return nil
		}
	})
	if err := actions(context.Background(), c, get, run); err != nil || calls != 4 || CheckResult(j, posted) != nil {
		t.Fatalf("actions parity: %v", err)
	}
	calls = 0
	env[imageKey] = "wrong digest"
	if err := actions(context.Background(), c, get, run); err == nil || calls != 2 {
		t.Fatal("image mismatch")
	}
	env[imageKey] = j.Image
	calls = 0
	env["GITHUB_REPOSITORY_ID"] = "43"
	if err := actions(context.Background(), c, get, run); err == nil || calls != 2 {
		t.Fatal("cross-repository session")
	}
	calls = 0
	env["GITHUB_REPOSITORY_ID"] = "42"
	tarball = []byte("bad source")
	if err := actions(context.Background(), c, get, run); err == nil || calls != 4 || posted.Passed {
		t.Fatal("failed to report invalid source")
	}
	calls = 0
	env["ACTIONS_ID_TOKEN_REQUEST_URL"] = "https://untrusted.example/token"
	if err := actions(context.Background(), c, get, run); err == nil || calls != 0 {
		t.Fatal("accepted unknown token issuer")
	}
}

func TestNoRedirect(t *testing.T) {
	c := client()
	c.Transport = transport(func(r *http.Request) *http.Response {
		if r.URL.Host != "controller.example.org" {
			t.Fatal("redirect followed")
		}
		res := response(nil)
		res.StatusCode = 302
		res.Header.Set("Location", "https://other.example.org/")
		return res
	})
	if requestJSON(context.Background(), c, "https://controller.example.org", "session", nil, nil) == nil {
		t.Error("redirect accepted")
	}
}
