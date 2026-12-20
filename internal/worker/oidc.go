package worker

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Identity must be constructed from enrollment and the controller's dispatch
// record, never from the caller-supplied token or the candidate repository.
type Identity struct {
	RepoID, RunID                    int64
	Audience, WorkflowRef, SourceSHA string
	Caller                           string // owner/repo/.github/workflows/ciphermend.yml
	Ref                              string // refs/heads/<default branch>
}

const issuer = "https://token.actions.githubusercontent.com"

var (
	errOIDC      = errors.New("Actions identity rejected")
	workflowName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+/\.github/workflows/[a-zA-Z0-9_.-]+\.ya?ml$`)
)

type claims struct {
	Iss, Aud, Sub, Repository, Ref, SHA string
	Exp, Iat, Nbf                       int64
	OwnerID                             string `json:"repository_owner_id"`
	RepoID                              string `json:"repository_id"`
	RunID                               string `json:"run_id"`
	Attempt                             string `json:"run_attempt"`
	Event                               string `json:"event_name"`
	Environment                         string `json:"runner_environment"`
	Caller                              string `json:"workflow_ref"`
	CallerSHA                           string `json:"workflow_sha"`
	Workflow                            string `json:"job_workflow_ref"`
	WorkflowSHA                         string `json:"job_workflow_sha"`
}

func (c claims) matches(want Identity, now int64) bool {
	callee, pin, ok := strings.Cut(want.WorkflowRef, "@")
	if !ok || !commitPattern.MatchString(pin) || !workflowName.MatchString(callee) || !workflowName.MatchString(want.Caller) || !commitPattern.MatchString(want.SourceSHA) || want.RepoID <= 0 || want.RunID <= 0 || want.Audience == "" || !strings.HasPrefix(want.Ref, "refs/heads/") {
		return false
	}
	if c.Iss != issuer || c.Aud != want.Audience || c.Exp <= now || c.Nbf <= 0 || c.Nbf > now || c.Iat < now-600 || c.Iat > now || c.Exp > c.Iat+600 {
		return false
	}
	if c.RepoID != strconv.FormatInt(want.RepoID, 10) || c.RunID != strconv.FormatInt(want.RunID, 10) || c.Attempt != "1" || c.Event != "workflow_dispatch" || c.Environment != "github-hosted" {
		return false
	}
	if c.Ref != want.Ref || c.SHA != want.SourceSHA || c.CallerSHA != want.SourceSHA || c.Caller != want.Caller+"@"+want.Ref || c.Workflow != want.WorkflowRef || c.WorkflowSHA != pin {
		return false
	}
	repo, _, _ := strings.Cut(want.Caller, "/.github/")
	if c.Repository != repo {
		return false
	}
	// GitHub issues either legacy or immutable default branch subjects.
	if c.Sub == "repo:"+repo+":ref:"+want.Ref {
		return true
	}
	owner, name, _ := strings.Cut(repo, "/")
	id, err := strconv.ParseInt(c.OwnerID, 10, 64)
	return err == nil && id > 0 && c.Sub == "repo:"+owner+"@"+c.OwnerID+"/"+name+"@"+c.RepoID+":ref:"+want.Ref
}

// VerifyOIDC pins GitHub.com's issuer, signing algorithm and JWKS endpoint.
// The controller consumes a successful dispatch only once.
func VerifyOIDC(ctx context.Context, raw string, expected Identity) error {
	return verifyOIDC(ctx, raw, expected, client(), time.Now())
}

func verifyOIDC(ctx context.Context, raw string, expected Identity, httpClient *http.Client, now time.Time) error {
	if len(raw) > 32<<10 {
		return errOIDC
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return errOIDC
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	h, err := decode(parts[0])
	var header struct {
		Alg, Kid, Typ string
		Crit          []string
	}
	if err != nil || json.Unmarshal(h, &header) != nil || header.Alg != "RS256" || header.Kid == "" || header.Typ != "JWT" || len(header.Crit) != 0 {
		return errOIDC
	}
	payload, err := decode(parts[1])
	var c claims
	if err != nil || json.Unmarshal(payload, &c) != nil || !c.matches(expected, now.Unix()) {
		return errOIDC
	}
	sig, err := decode(parts[2])
	if err != nil {
		return errOIDC
	}
	var jwks struct {
		Keys []struct{ Kid, Kty, Alg, Use, N, E string }
	}
	if requestJSON(ctx, httpClient, issuer+"/.well-known/jwks", "", nil, &jwks) != nil {
		return errOIDC
	}
	for _, k := range jwks.Keys {
		if k.Kid != header.Kid || k.Kty != "RSA" || k.Alg != "RS256" || k.Use != "sig" || k.E != "AQAB" {
			continue
		}
		n, err := decode(k.N)
		if err != nil || len(n) < 256 || len(n) > 512 {
			return errOIDC
		}
		key := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
		hash := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if key.N.BitLen() >= 2048 && rsa.VerifyPKCS1v15(key, crypto.SHA256, hash[:], sig) == nil {
			return nil
		}
	}
	return errOIDC
}
