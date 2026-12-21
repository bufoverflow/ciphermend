package controller

import (
	"testing"
	"time"
)

func TestControllerRegistryContinuity(t *testing.T) {
	s, _, st := setupReview(t)
	now := time.Now().UTC()
	if s.registryRevision(now) != "" || !s.registryCurrent(nil) {
		t.Fatal("legacy installation could not start")
	}
	p, write := registryFixture(t, s)
	write(p)
	reg, err := s.trustedRegistry(now)
	if err != nil {
		t.Fatal(err)
	}
	ref := registryRef(reg)
	if s.registryRevision(now) != reg.Digest || !s.registryCurrent(ref) || s.registryCurrent(nil) {
		t.Fatal("expected verified inventory binding")
	}
	st.Report.Registry = ref
	if s.registryRevision(ref.Expires) != "unavailable" || st.freshness(ref.Expires) == "current" {
		t.Fatal("expired release remained active")
	}
	p.Generation++
	write(p)
	if s.registryRevision(now) == ref.Digest || s.registryCurrent(ref) {
		t.Fatal("stale generation accepted")
	}
	s.C.Registry = ""
	s.C.RegistryKey = ""
	if _, err := s.trustedRegistry(now); err == nil || s.registryCurrent(nil) {
		t.Fatal("registry silently disabled after adoption")
	}
}
