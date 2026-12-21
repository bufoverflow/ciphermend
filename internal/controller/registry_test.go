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

	"github.com/bufoverflow/ciphermend/internal/registry"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func registryFixture(t *testing.T, s *Service) (registry.Payload, func(registry.Payload)) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.C.Registry = filepath.Join(t.TempDir(), "registry.json")
	s.C.RegistryKey = base64.StdEncoding.EncodeToString(pub)
	write := func(p registry.Payload) {
		t.Helper()
		raw, err := json.Marshal(registry.Envelope{Payload: p, Signature: ed25519.Sign(priv, p.SigningBytes())})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.C.Registry, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	p := registry.Payload{
		Generation: 1, Expires: time.Now().UTC().Add(time.Hour),
		Algorithms: []registry.Algorithm{{ID: "SHA-256", Classical: 2, Quantum: 2, Family: "sha2"}},
		Advisories: []registry.Advisory{{
			ID: "CPA-2026-0001", Algorithm: "SHA-256", State: "reported",
			Source: "https://example.org/advisory", Effect: "review", Priority: "planned",
		}},
	}
	write(p)
	return p, write
}

func TestRegistryHighWaterSurvivesRestart(t *testing.T) {
	s, r, _ := setupReview(t)
	initial, write := registryFixture(t, s)
	restart := func() (*Service, State) {
		t.Helper()
		// Keep only durable state and configuration across the restart.
		next := &Service{C: s.C, DB: s.DB, Remote: s.Remote, Run: s.Run, Secret: s.Secret}
		if err := next.Init(nil); err != nil {
			t.Fatal(err)
		}
		st, err := next.load(1)
		if err != nil {
			t.Fatal(err)
		}
		st.Current = []string{"advisory"}
		return next, st
	}
	s, st := restart()
	review := func(p registry.Payload) {
		t.Helper()
		reg, err := registry.Load(s.C.Registry, s.C.RegistryKey, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if err := s.review(t.Context(), s.Grants[1], &st); err != nil {
			t.Fatal(err)
		}
		if ref := st.Report.Registry; ref == nil || ref.Digest != reg.Digest || ref.Generation != p.Generation || !ref.Expires.Equal(p.Expires) {
			t.Fatalf("missing or mismatched registry metadata: %+v", ref)
		}
	}
	review(initial)
	before := st.Policy
	review(initial)
	if st.Policy != before {
		t.Fatal("identical registry changed policy")
	}
	next := initial
	next.Generation++
	next.Advisories = []registry.Advisory{}
	write(next)
	review(next)
	if st.Policy == before || st.SHA != r.snapshot {
		t.Fatal("changed registry did not trigger policy refresh on unchanged source")
	}
	if err := s.finish(st, nil); err != nil {
		t.Fatal(err)
	}
	s, st = restart()
	if st.Report.Registry == nil || st.Report.Registry.Generation != next.Generation {
		t.Fatal("registry metadata lost after restart")
	}
	fork := next
	fork.Expires = next.Expires.Add(time.Minute)
	for _, p := range []registry.Payload{initial, fork, initial} {
		write(p)
		count := len(r.published)
		if err := s.review(t.Context(), s.Grants[1], &st); err == nil || len(r.published) != count {
			t.Fatalf("accepted rollback or fork at generation %d", p.Generation)
		}
	}
	write(next)
	review(next)
	s.C.Registry, s.C.RegistryKey = "", ""
	if err := s.review(t.Context(), s.Grants[1], &st); err == nil {
		t.Fatal("clearing registry configuration bypassed persisted high-water mark")
	}
}

func TestRegistryChangedDuringValidation(t *testing.T) {
	s, r, st := setupReview(t)
	p, write := registryFixture(t, s)
	s.Run = func(ctx context.Context, root string, job worker.Job) (worker.Result, error) {
		next := p
		next.Generation++
		write(next)
		return passing(ctx, root, job)
	}
	if err := s.review(t.Context(), s.Grants[1], &st); err == nil {
		t.Fatal("accepted validation based on stale registry")
	}
	if len(r.published) != 1 || r.published[0].Ready || !strings.Contains(r.published[0].Body, st.Report.Registry.Digest) {
		t.Fatal("expected only the original draft with registry provenance")
	}
	// No state was saved via finish. The higher observed generation must
	// still prevent the older payload from being restored.
	write(p)
	if _, err := s.trustedRegistry(time.Now()); err == nil {
		t.Fatal("failed validation lost the accepted high-water mark")
	}
}

func TestRegistryFailureWithdrawsReadyPR(t *testing.T) {
	for _, scenario := range []string{"unreadable", "malformed", "wrong-key", "expired"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, st := approvedReview(t)
			if err := s.review(t.Context(), s.Grants[1], &st); err != nil {
				t.Fatal(err)
			}
			if len(r.published) != 2 || !r.published[1].Ready {
				t.Fatal("expected previously approved PR")
			}
			p, write := registryFixture(t, s)
			switch scenario {
			case "unreadable":
				s.C.Registry = filepath.Join(t.TempDir(), "missing.json")
			case "malformed":
				if err := os.WriteFile(s.C.Registry, []byte("{}"), 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-key":
				s.C.RegistryKey = base64.StdEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))
			case "expired":
				p.Expires = time.Now().UTC().Add(-time.Hour)
				write(p)
			}
			if err := s.review(t.Context(), s.Grants[1], &st); err == nil {
				t.Fatal("invalid configured registry accepted")
			}
			if len(r.invalidated) != 1 || r.invalidated[0] != 35 || len(r.published) != 2 {
				t.Fatal("registry failure must revoke the existing approval and block new publication")
			}
			if rec := st.Records[r.published[1].Key]; rec.Delivery.State != "investigation-draft" || rec.State == "ready-for-review" {
				t.Fatal("record retained stale approval after registry failure")
			}
		})
	}
}
