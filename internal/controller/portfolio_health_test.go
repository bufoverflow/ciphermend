package controller

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/gates"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

func healthPortfolio(t *testing.T, s *Service) portfolio {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, inventoryURL, nil)
	req.Header.Set("Authorization", "Bearer "+readerKey)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	var p portfolio
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(rec.Body.Bytes(), &p) != nil {
		t.Fatal("unavailable portfolio", rec.Code)
	}
	for _, secret := range []string{readerKey, repoToken, "private-detail", "foreign/private", "mirror/origin"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatal("portfolio exposed confidential data")
		}
	}
	return p
}

func TestPortfolioHealthAndIsolation(t *testing.T) {
	s := portfolioFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	sha := strings.Repeat("a", 40)
	good := Record{State: "ready-for-review", Priority: "now", Evidence: "fix-validated", FirstSeen: now.Add(-time.Hour),
		Delivery:   forge.Delivery{State: "ready-for-review", Head: strings.Repeat("b", 40), Number: 7, URL: "private-detail"},
		Validation: &worker.Result{Passed: true, SourceSHA: sha, Summary: "private-detail"}}
	ledger := model.Ledger{DB: s.DB}
	for _, id := range []int64{1, 3, 5} {
		if _, send, err := ledger.Begin(id, 10000, 1000, "bill", "private-detail", now); err != nil || !send {
			t.Fatal(err)
		}
		if err := ledger.Settle(id, "bill", 1, id*100, "private-detail"); err != nil {
			t.Fatal(err)
		}
		if _, send, err := ledger.Begin(id, 10000, id*7, "pending", "private-detail", now); err != nil || !send {
			t.Fatal(err)
		}
		if err := s.update(id, func(st *State) error {
			st.Status, st.Pending, st.NextReview = "complete", nil, now.Add(time.Hour)
			st.SHA, st.InventoryAt = sha, now.Add(-time.Minute)
			st.Report.Coverage = inventory.Coverage{Attempted: 2, Completed: 2}
			st.Records = map[string]Record{"ready": good}
			if id == 1 {
				st.Records["cooldown"] = Record{State: "cooldown", Reason: "private-detail", FirstSeen: now.Add(-2 * time.Hour)}
				st.Records["draft"] = Record{State: "investigation-draft", Validation: good.Validation,
					Delivery: forge.Delivery{State: "investigation-draft", Number: 8},
					Core: &gates.Report{Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour), Reason: "private-detail",
						Checks: gates.Checks{KnownAnswer: "pass", Negative: "fail", Differential: "not-run", ConstantTime: "pass", PatchReview: "private-detail"}}}
				for n, private := range map[string]Record{
					"hidden": {State: "blocked", Private: true}, "destination": {State: "blocked", PrivateOnly: true},
					"advisory": {State: "blocked", AdvisoryID: "private-detail"}, "upstream": {State: "needs-review", Upstream: "private-detail"},
					"legacy": {State: "private_validation_required"}, "other": {State: "private-detail"}, "closed": {State: "closed"},
					"adopted": {State: "human-adopted"}, "ignored": {State: "suppressed"},
				} {
					private.Priority = "now"
					private.FirstSeen = now.Add(-24 * time.Hour)
					st.Records[n] = private
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	p := healthPortfolio(t, s)
	if p.Current != 2 || p.Health["attention"] != 1 || p.Health["healthy"] != 1 || p.ModelMonth != now.Format("2006-01") {
		t.Fatal("wrong enrollment or month")
	}
	m := p.Metrics
	if m.Backlog != 4 || m.Open != 3 || m.Ready != 2 || m.Urgent != 2 || m.ReadyRatio == nil || *m.ReadyRatio != 0.5 || m.Oldest == nil || *m.Oldest < 7200 || *m.Oldest >= 7300 ||
		m.Spent != 400 || m.Reserved != 28 || m.Gates != (gateTotals{Pass: 5, Fail: 1, NotRun: 3}) || !reflect.DeepEqual(m.Holds, map[string]int{"core_verification": 1, "cooldown": 1}) {
		t.Fatalf("incorrect weighted totals %+v", m)
	}
	row := p.Repositories[0]
	if row.ScanState != "complete" || row.ScanAge == nil || *row.ScanAge < 60 || row.Metrics.Spent != 100 || row.Metrics.Reserved != 7 || row.Metrics.ReadyRatio == nil || *row.Metrics.ReadyRatio != 1.0/3 {
		t.Fatal("incorrect repository health")
	}
	g := s.Grants[3]
	g.Name, g.MirrorFor = "mirror/origin", 1
	s.Grants[3] = g
	p = healthPortfolio(t, s)
	if len(p.Repositories) != 1 || p.Metrics.Spent != 100 || p.Metrics.Reserved != 7 || p.Metrics.Backlog != 3 {
		t.Fatal("mirror influenced aggregate metrics")
	}
	if err := s.update(1, func(st *State) error { st.Pending = []string{"private-detail"}; return nil }); err != nil {
		t.Fatal(err)
	}
	p = healthPortfolio(t, s)
	if p.Stale != 1 || p.Repositories[0].ScanState != "queued" || p.Metrics.Backlog != 0 || p.Metrics.ReadyRatio != nil || p.Metrics.Oldest != nil || p.Metrics.Spent != 100 {
		t.Fatal("stale actions must be omitted but month totals should remain")
	}
	if err := s.update(1, func(st *State) error { st.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	p = healthPortfolio(t, s)
	if p.Disabled != 1 || p.Repositories[0].ScanAge != nil || p.Metrics.Spent != 0 || p.Metrics.Reserved != 0 || p.Health["disabled"] != 1 {
		t.Fatal("disabled data exposed")
	}
}

func TestPortfolioCoreGateExpiry(t *testing.T) {
	s, _, st := approvedReview(t)
	if err := s.review(t.Context(), s.Grants[1], &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Records) != 1 {
		t.Fatal("expected a single approved record")
	}
	for _, r := range st.Records {
		// Reuse the signed fixture to simulate an otherwise public repair.
		r.PrivateOnly = false
		m := maintenanceMetrics{Holds: map[string]int{}}
		m.observe(&st, r, time.Now())
		if m.Gates.Pass != 6 || m.Ready != 1 {
			t.Fatal("approved checks omitted")
		}
		m = maintenanceMetrics{Holds: map[string]int{}}
		m.observe(&st, r, time.Now().Add(2*time.Hour))
		if m.Gates.Pass != 1 || m.Gates.NotRun != 5 || m.Ready != 0 || m.Holds["core_verification"] != 1 {
			t.Fatal("expired approval counted")
		}
	}
}

func TestPortfolioUsageRange(t *testing.T) {
	for _, bad := range []maintenanceMetrics{{Spent: -1}, {Reserved: -1}, {Spent: math.MaxInt64}, {Reserved: math.MaxInt64}} {
		m := maintenanceMetrics{Spent: 1, Reserved: 1}
		if m.add(bad) == nil {
			t.Fatal("accepted invalid or overflowing usage")
		}
	}
}

func TestPortfolioPublicReviewHistory(t *testing.T) {
	s := portfolioFixture(t)
	now := time.Now().UTC()
	previous := Record{State: "ready-for-review", Basis: "unchanged", Delivery: forge.Delivery{State: "ready-for-review", Number: 8}}
	private := previous
	private.Private = true
	if err := s.update(1, func(st *State) error {
		st.SHA = "same-head"
		st.AdvisoryActive = now.Add(-90 * time.Second)
		st.AdvisoryQueued = now.Add(-5 * time.Second)
		st.Records = map[string]Record{"first": previous, "duplicate": previous, "sensitive": private, "changed": previous}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cur, e := s.load(1)
	if e != nil {
		t.Fatal(e)
	}
	cur.Status = "complete"
	for _, key := range []string{"duplicate", "sensitive", "changed"} {
		rec := cur.Records[key]
		rec.Delivery.Number = 9
		if key == "changed" {
			rec.Basis = "changed"
		}
		cur.Records[key] = rec
	}
	if e := s.finish(cur, nil); e != nil {
		t.Fatal(e)
	}
	p := healthPortfolio(t, s)
	m := p.Metrics
	if m.Replays != 2 || m.Duplicates != 1 || m.DuplicateRate == nil || *m.DuplicateRate != 0.5 || m.AdvisorySamples != 1 || m.AdvisoryMean == nil || *m.AdvisoryMean < 90 || *m.AdvisoryMean > 120 {
		t.Fatalf("wrong public review metrics %+v", m)
	}
	if p.Repositories[1].Metrics.DuplicateRate != nil || p.Repositories[1].Metrics.AdvisoryMean != nil {
		t.Fatal("populated missing samples")
	}
	after, err := s.load(1)
	if err != nil || !after.AdvisoryActive.IsZero() || !after.AdvisoryQueued.Equal(cur.AdvisoryQueued) {
		t.Fatal("lost concurrent public event", err)
	}
	after.AdvisoryActive = now.Add(-time.Minute)
	if err := s.finish(after, context.Canceled); err != nil {
		t.Fatal(err)
	}
	retry, e := s.load(1)
	if e != nil || !retry.AdvisoryQueued.Equal(after.AdvisoryActive) || !retry.AdvisoryActive.IsZero() {
		t.Fatal("lost earlier timestamp on retry")
	}
	m = healthPortfolio(t, s).Metrics
	if m.AdvisorySamples != 1 || m.Replays != 2 {
		t.Fatal("counted unsuccessful retry")
	}
}
