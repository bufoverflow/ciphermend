package controller

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/forge"
)

type advisorySink struct {
	*testRemote
	posted    []forge.Disclosure
	ambiguous bool
	recoverID string
}

func (a *advisorySink) Private(context.Context) (bool, error) { return false, nil }
func (a *advisorySink) LookupAdvisory(context.Context, string) (string, error) {
	return a.recoverID, nil
}
func (a *advisorySink) DraftAdvisory(_ context.Context, d forge.Disclosure) (string, error) {
	a.posted = append(a.posted, d)
	if a.ambiguous {
		return "", errors.New("uncertain delivery")
	}
	return "GHSA-aaaa-bbbb-cccc", nil
}
func TestBoundPrivateMirror(t *testing.T) {
	for _, scenario := range []string{"valid", "wrong-head", "unpaired", "disabled", "other-tenant", "ambiguous", "mirror-renamed"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, st := setupReview(t)
			r.config = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\ndisclosure:\n  private-mirror: example/interop\n"
			g := s.Grants[1]
			g.MirrorFor = 3
			g.AllowPrivate = true
			g.recipes[0].Private = true
			source := s.Grants[3]
			source.MirrorID = 1
			a := &advisorySink{testRemote: &testRemote{head: r.head}}
			switch scenario {
			case "unpaired":
				source.MirrorID = 0
			case "other-tenant":
				source.Installation = 123
			case "wrong-head":
				a.head = strings.Repeat("c", 40)
			case "ambiguous":
				a.ambiguous = true
			case "mirror-renamed":
				r.config = strings.ReplaceAll(r.config, "example/interop", "example/other")
			case "disabled":
				if err := s.update(3, func(st *State) error { st.Disabled = true; return nil }); err != nil {
					t.Fatal(err)
				}
			}
			s.Grants[1] = g
			s.Grants[3] = source
			s.Remote = func(_ context.Context, who Grant) (Remote, error) {
				if who.ID == 1 {
					return r, nil
				}
				return a, nil
			}
			err := s.review(t.Context(), g, &st)
			if scenario != "valid" && scenario != "ambiguous" {
				if err == nil || len(a.posted) != 0 || len(r.published) != 0 {
					t.Fatal("invalid mirror attempted delivery")
				}
				return
			}
			if len(a.posted) != 1 || len(a.published) != 0 || len(r.published) != 1 || r.published[0].Ready || !r.published[0].PrivateOnly || !strings.Contains(a.posted[0].Description, "example/interop/pull/35") {
				t.Fatal("unexpected private path", err)
			}
			if (err != nil) != a.ambiguous {
				t.Fatal(err)
			}
			if err := s.finish(st, err); err != nil {
				t.Fatal(err)
			}
			st, err = s.load(1)
			if err != nil {
				t.Fatal(err)
			}
			if a.ambiguous {
				if err := s.review(t.Context(), g, &st); err == nil {
					t.Fatal("unknown delivery marked successful")
				}
				a.recoverID = "GHSA-aaaa-bbbb-cccc"
			}
			if err := s.review(t.Context(), g, &st); err != nil {
				t.Fatal(err)
			}
			record := st.Records[r.published[0].Key]
			if len(a.posted) != 1 || record.AdvisoryID != "GHSA-aaaa-bbbb-cccc" || record.Upstream == "" || strings.Contains(record.Upstream, "example/interop") {
				t.Fatal("duplicate or unredacted advisory")
			}
		})
	}
}
