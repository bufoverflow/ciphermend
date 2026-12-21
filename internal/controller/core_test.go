package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/gates"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func approvedReview(t *testing.T) (*Service, *testRemote, State) {
	t.Helper()
	s, r, st := setupReview(t)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := s.Grants[1]
	g.CoreVerifier = base64.StdEncoding.EncodeToString(pub)
	g.CoreEvidence = filepath.Join(t.TempDir(), "evidence.json")
	s.Grants[1] = g
	g.Publish = false
	dry := st
	if err := s.review(t.Context(), g, &dry); err != nil {
		t.Fatal(err)
	}
	if len(dry.Records) != 1 {
		t.Fatal("expected one core fixture")
	}
	for _, rec := range dry.Records {
		if rec.Core == nil || rec.Core.Passed(time.Now()) {
			t.Fatal("missing verifier must block")
		}
		now := time.Now().UTC()
		a := gates.Attestation{Subject: rec.Core.Subject, Issued: now.Add(-time.Minute), Expires: now.Add(time.Hour), Checks: gates.Checks{KnownAnswer: "pass", Negative: "pass", Differential: "pass", ConstantTime: "pass", PatchReview: "pass"}}
		data, err := json.Marshal([]gates.Entry{{Attestation: a, Signature: ed25519.Sign(priv, a.SigningBytes())}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(g.CoreEvidence, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	return s, r, st
}

func TestOfflineCoreCannotPromote(t *testing.T) {
	s, r, st := setupReview(t)
	if err := s.review(t.Context(), s.Grants[1], &st); err != nil {
		t.Fatal(err)
	}
	if st.Status != "needs-review" || len(r.published) != 2 {
		t.Fatal(st.Status, len(r.published))
	}
	for _, p := range r.published {
		rec := st.Records[p.Key]
		if p.Ready || p.CoreApproved || !strings.Contains(p.Body, "not-run") || rec.Evidence == "fix-validated" || !rec.Validation.Passed || rec.Release.Status != "held" {
			t.Fatal("ordinary validation approved a core change")
		}
	}
}
func TestCoreApprovalWithdrawn(t *testing.T) {
	for _, scenario := range []string{"tampered", "policy", "base", "removed"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, st := approvedReview(t)
			g := s.Grants[1]
			if err := s.review(t.Context(), g, &st); err != nil {
				t.Fatal(err)
			}
			if !r.published[1].Ready || !r.published[1].CoreApproved {
				t.Fatal("missing initial approval")
			}
			if !st.reviewExpired(time.Now().Add(2*time.Hour)) || st.reviewExpired(time.Now()) {
				t.Fatal("expiry scheduling failed")
			}
			switch scenario {
			case "tampered":
				if err := os.WriteFile(g.CoreEvidence, []byte("[]"), 0600); err != nil {
					t.Fatal(err)
				}
			case "policy":
				g.recipes[0].Basis += " revised"
			case "base":
				r.snapshot = strings.Repeat("c", 40)
				r.head = r.snapshot
			case "removed":
				g.CoreEvidence = ""
			}
			if err := s.review(t.Context(), g, &st); err != nil {
				t.Fatal(err)
			}
			if r.published[len(r.published)-1].Ready || st.Status != "needs-review" {
				t.Fatal("retained stale approval")
			}
		})
	}
}

func TestReleaseRechecksCoreBinding(t *testing.T) {
	s, r, _ := approvedReview(t)
	persistReleaseReview(t, s, s.Grants[1])
	st, err := s.load(1)
	if err != nil {
		t.Fatal(err)
	}
	key := r.published[1].Key
	original := st.Records[key]
	for _, field := range []string{"missing", "expired", "files", "repository", "policy", "profile", "base", "key"} {
		rec := original
		report := *rec.Core
		rec.Core = &report
		switch field {
		case "missing":
			rec.Core = nil
		case "expired":
			report.Expires = time.Now().Add(-time.Minute)
		case "files":
			report.Subject.Files = strings.Repeat("d", 64)
		case "repository":
			report.Subject.Repository++
		case "policy":
			report.Subject.Policy = strings.Repeat("e", 64)
		case "profile":
			report.Subject.Profile = "test"
		case "base":
			report.Subject.Base = strings.Repeat("a", 40)
		case "key":
			report.Subject.Key = strings.Repeat("f", 32)
		}
		st.Records[key] = rec
		if q := releases(st, time.Now()); len(q.Entries) != 1 || q.Entries[0].Plan.Status != "held" {
			t.Errorf("%s retained release eligibility", field)
		}
	}
}

func TestCoreRevokedDuringValidation(t *testing.T) {
	s, r, st := approvedReview(t)
	g := s.Grants[1]
	s.Run = func(ctx context.Context, root string, j worker.Job) (worker.Result, error) {
		if err := os.WriteFile(g.CoreEvidence, []byte("[]"), 0600); err != nil {
			t.Fatal(err)
		}
		return passing(ctx, root, j)
	}
	if err := s.review(t.Context(), g, &st); err != nil {
		t.Fatal(err)
	}
	if len(r.published) != 2 || r.published[1].Ready {
		t.Fatal("evidence removed during validation still approved a core PR")
	}
}
