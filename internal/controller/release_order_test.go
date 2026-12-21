package controller

import (
	"slices"
	"testing"
	"time"
)

func TestReleaseSharedFileOrdering(t *testing.T) {
	s, _, _ := approvedReview(t)
	persistReleaseReview(t, s, s.Grants[1])
	st, err := s.load(1)
	if err != nil {
		t.Fatal(err)
	}
	var original Record
	for _, r := range st.Records {
		original = r
	}
	if original.Release == nil {
		t.Fatal("missing prepared plan")
	}
	st.Records = map[string]Record{}
	for _, key := range []string{"c", "a", "b"} {
		r := original
		r.Key = key
		plan := *original.Release
		plan.Scope = "integration"
		if key == "c" {
			plan.Files = []string{"independent.mjs"}
		}
		r.Release = &plan
		st.Records[key] = r
	}
	q := releases(st, time.Now())
	if len(q.Entries) != 3 || q.Entries[0].Key != "a" || q.Entries[0].Plan.Status != "prepared" ||
		q.Entries[1].Key != "b" || q.Entries[1].Plan.Status != "held" ||
		!slices.Equal(q.Entries[1].RevalidateAfter, []string{"a"}) || q.Entries[2].Plan.Status != "prepared" {
		t.Fatal("shared-file revalidation did not serialize changes")
	}
	if st.Records["b"].Release.Status != "prepared" {
		t.Fatal("queue mutated saved evidence")
	}
}
