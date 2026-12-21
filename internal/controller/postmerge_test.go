package controller

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/forge"
)

type mergedFixture struct {
	*advisorySink
	t                           *testing.T
	root, key, headSHA, baseSHA string
	merged                      bool
	mergeErr                    error
	lookups                     int
}

func (m *mergedFixture) Private(context.Context) (bool, error) { return true, nil }

func (m *mergedFixture) Publish(ctx context.Context, p forge.Proposal) (forge.Delivery, error) {
	d, err := m.testRemote.Publish(ctx, p)
	if m.key != "" && p.Key != m.key {
		d.Number, d.Head = 52, strings.Repeat("f", 40)
	}
	return d, err
}

func (m *mergedFixture) Snapshot(_ context.Context, dest string) (string, error) {
	return m.snapshot, os.CopyFS(dest, os.DirFS(m.root))
}

func (m *mergedFixture) MergedRepair(_ context.Context, number int, key, head, base, merge string) (bool, error) {
	m.t.Helper()
	m.lookups++
	if key != m.key || number != 35 || head != m.headSHA || base != m.baseSHA || merge != m.snapshot || merge == base {
		m.t.Fatal("merge lookup did not bind the original proposal and current snapshot")
	}
	return m.merged, m.mergeErr
}

func (m *mergedFixture) put(file string, data []byte) {
	m.t.Helper()
	if err := os.WriteFile(filepath.Join(m.root, file), data, 0600); err != nil {
		m.t.Fatal(err)
	}
}

func TestVerifiedCoreReleaseDraft(t *testing.T) {
	for _, scenario := range []string{
		"verified", "not-merged", "ambiguous", "modified-source", "modified-regression", "expired-evidence",
		"wrong-validation", "stale-validation", "missing-approval", "planned", "disabled", "missing-severity", "unknown-version", "private-repair",
	} {
		t.Run(scenario, func(t *testing.T) {
			s, r, st := approvedReview(t)
			g := s.Grants[1]
			g.Releases, g.Severity = true, "high"
			s.Grants[g.ID] = g
			remote := &mergedFixture{advisorySink: &advisorySink{testRemote: r}, t: t, root: t.TempDir(), baseSHA: r.snapshot, merged: true}
			if err := os.CopyFS(remote.root, os.DirFS("../../examples/interop")); err != nil {
				t.Fatal(err)
			}
			remote.put("VERSION", []byte("1.2.3\n"))
			remote.put("CHANGELOG.md", []byte("# Changelog\n\nExisting notes.\n"))
			s.Remote = func(context.Context, Grant) (Remote, error) { return remote, nil }
			if err := s.review(t.Context(), g, &st); err != nil {
				t.Fatal(err)
			}
			if len(r.published) != 2 || !r.published[1].Ready || !r.published[1].CoreApproved || len(remote.posted) != 0 {
				t.Fatal("expected a verified core proposal and no pre-merge advisory")
			}
			p := r.published[1]
			rec := st.Records[p.Key]
			rec.Priority = "now"
			remote.key, remote.headSHA = p.Key, rec.Delivery.Head
			for path, data := range p.Files {
				remote.put(path, data)
			}
			r.head = strings.Repeat("c", 40)
			r.snapshot = r.head
			switch scenario {
			case "not-merged":
				remote.merged = false
			case "ambiguous":
				remote.mergeErr = errors.New("missing authoritative merge information")
			case "modified-source":
				remote.put("tag.go", append([]byte("// unrelated change\n"), p.Files["tag.go"]...))
			case "modified-regression":
				remote.put(g.recipes[0].TestPath, []byte("package interop\n"))
			case "expired-evidence":
				rec.Core.Expires = time.Now().Add(-time.Minute)
			case "wrong-validation":
				rec.Validation.Digest = strings.Repeat("f", 64)
			case "stale-validation":
				rec.Validation.SourceSHA = strings.Repeat("a", 40)
			case "missing-approval":
				rec.Core = nil
			case "planned":
				rec.Priority = "planned"
			case "disabled":
				g.Releases = false
			case "missing-severity":
				g.Severity = ""
			case "unknown-version":
				remote.put("VERSION", []byte("next\n"))
			case "private-repair":
				rec.Private = true
			}
			st.Records[p.Key] = rec
			s.Grants[g.ID] = g
			// Persist exactly what post-merge reconciliation would see after a restart.
			reload := func() {
				t.Helper()
				if err := s.finish(st, nil); err != nil {
					t.Fatal(err)
				}
				saved, err := s.load(g.ID)
				if err != nil {
					t.Fatal(err)
				}
				st = saved
				st.Current = []string{"push"}
			}
			reload()
			err := s.review(t.Context(), g, &st)
			if scenario != "verified" {
				if scenario == "ambiguous" && err == nil {
					t.Fatal("GitHub merge lookup failure was not propagated")
				}
				if scenario != "ambiguous" && err != nil {
					t.Fatal("unexpected failure instead of holding release", err)
				}
				if len(r.published) != 2 || len(remote.posted) != 0 {
					t.Fatalf("invalid release wrote %d extra proposals and %d advisories", len(r.published)-2, len(remote.posted))
				}
				return
			}
			if err != nil || remote.lookups == 0 || len(r.published) != 3 || len(remote.posted) != 1 {
				t.Fatalf("expected verified draft and advisory, got %d merge checks, %d publications, %d advisories, error %v", remote.lookups, len(r.published), len(remote.posted), err)
			}
			draft := r.published[2]
			if draft.Ready || draft.Scope != "integration" || draft.PrivateOnly != p.PrivateOnly || draft.BaseSHA != r.snapshot || draft.Key == "" || draft.Key == p.Key || len(draft.Files) != 2 || string(draft.Files["VERSION"]) != "1.2.4\n" {
				t.Fatal("invalid release draft or version")
			}
			log := string(draft.Files["CHANGELOG.md"])
			for _, want := range []string{"Existing notes.", "1.2.4", "#35", rec.Release.Compatibility, rec.Release.Recovery} {
				if !strings.Contains(log, want) {
					t.Fatal("changelog lacks release details or removed prior notes")
				}
			}
			advisory := remote.posted[0]
			if advisory.Fixed != "1.2.4" || advisory.Severity != "high" || advisory.Affected != "= 1.2.3" || advisory.Key != draft.Key || !strings.Contains(advisory.Description, "#52") {
				t.Fatal("draft advisory missing affected or fixed versions and severity")
			}
			reload()
			if prepared := st.Prepared[draft.Key]; prepared.Status != "prepared" || prepared.Delivery.Number != 52 || prepared.Repair != 35 || prepared.Merge != r.snapshot || prepared.Advisory != "GHSA-aaaa-bbbb-cccc" {
				t.Fatal("post-merge preparation was not durably bound to the repair, release, advisory and merge commit")
			}
			if err := s.review(t.Context(), g, &st); err != nil || len(r.published) != 3 || len(remote.posted) != 1 {
				t.Fatal("replayed merge created duplicate release work", err)
			}
		})
	}
}
