package controller

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
)

const (
	inventoryURL = "/v1/installations/2/inventory"
	readerKey    = "installation-two-inventory-reader"
	otherKey     = "installation-four-inventory-reader"
)

type algorithmRow struct {
	Algorithm, Purpose string
	Uses, Repositories int
	IDs                []int64 `json:"repository_ids"`
}

type inventoryResponse struct {
	Installation int64 `json:"installation_id"`
	Repositories []struct {
		ID                     int64
		Name, Freshness        string
		SHA                    string    `json:"source_sha"`
		ScannedAt              time.Time `json:"scanned_at"`
		Coverage               inventory.Coverage
		Uses, Unresolved, Gaps int
	}
	Algorithms                        []algorithmRow
	Coverage                          inventory.Coverage
	Uses, Unresolved, Stale, Disabled int
	Current, Unscanned                int
}

func portfolioFixture(t *testing.T) *Service {
	t.Helper()
	base, _, _ := setupReview(t)
	t.Setenv("READER_TWO", readerKey)
	t.Setenv("READER_FOUR", otherKey)
	t.Setenv("REPO_FIVE", "separate-repository-five-secret")
	config := base.C
	foreign := config.Grants[0]
	foreign.ID, foreign.Installation, foreign.Name, foreign.TokenEnv = 5, 4, "foreign/private", "REPO_FIVE"
	config.Grants = []Grant{config.Grants[1], foreign, config.Grants[0]}
	config.Portfolios = []PortfolioGrant{
		{Installation: 2, TokenEnv: "READER_TWO"},
		{Installation: 4, TokenEnv: "READER_FOUR"},
	}
	s := &Service{DB: base.DB, Secret: base.Secret, Remote: base.Remote, C: config}
	if err := s.Init(nil); err != nil {
		t.Fatal(err)
	}
	return s
}

func readPortfolio(t *testing.T, s *Service, path, token string, want int) inventoryResponse {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != want || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET %s returned %d, expected %d with no-store", path, rec.Code, want)
	}
	for _, secret := range []string{repoToken, readerKey, otherKey, "private-detail", "foreign/private"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Fatal("installation inventory disclosed a credential, private evidence or a foreign repository")
		}
	}
	var result inventoryResponse
	if want == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
	}
	return result
}

func TestPortfolioAccess(t *testing.T) {
	s := portfolioFixture(t)
	for _, token := range []string{"", repoToken, otherKey, string(s.Secret)} {
		readPortfolio(t, s, inventoryURL, token, http.StatusForbidden)
	}
	for _, path := range []string{"/v1/installations/4/inventory", "/v1/installations/99/inventory", "/v1/repositories/1/inventory"} {
		readPortfolio(t, s, path, readerKey, http.StatusForbidden)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, inventoryURL, nil)
	req.Header.Set("Authorization", "Bearer "+readerKey)
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected a read-only endpoint, got %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/v1/repositories/1/reviews", nil)
	req.Header.Set("Authorization", "Bearer "+readerKey)
	req.Header.Set("Idempotency-Key", "portfolio-must-not-enqueue")
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatal("installation reader could request a review")
	}
	initial := readPortfolio(t, s, inventoryURL, readerKey, http.StatusOK)
	if initial.Installation != 2 || len(initial.Repositories) != 2 || initial.Unscanned != 2 || initial.Uses != 0 || initial.Repositories[0].Freshness != "unscanned" {
		t.Fatalf("initial inventory %+v", initial)
	}
	// A removed grant must no longer expose its persisted row.
	delete(s.Grants, 1)
	remaining := readPortfolio(t, s, inventoryURL, readerKey, http.StatusOK)
	if len(remaining.Repositories) != 1 || remaining.Repositories[0].ID != 3 {
		t.Fatal("returned a repository outside the active grants")
	}
	if err := s.update(3, func(st *State) error {
		st.Installation = 4
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	readPortfolio(t, s, inventoryURL, readerKey, http.StatusInternalServerError)
}

func TestPortfolioUniqueCredentials(t *testing.T) {
	s := portfolioFixture(t)
	const provider = "provider-key-never-valid-for-inventory"
	t.Setenv("TEST_PROVIDER", provider)
	s.C.Profiles = map[string]model.Profile{"test": {Name: "test-v1", URL: "https://example.invalid", TokenEnv: "TEST_PROVIDER", MaxCharge: 1000}}
	for name, value := range map[string]string{
		"empty": "", "short": "short", "repository": repoToken, "other reader": otherKey, "webhook": string(s.Secret), "provider": provider,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("READER_TWO", value)
			invalid := &Service{DB: s.DB, Secret: s.Secret, Remote: s.Remote, C: s.C}
			if invalid.Init(nil) == nil {
				t.Fatal("accepted invalid installation reader credential")
			}
		})
	}
}

func TestPortfolioCurrentInventory(t *testing.T) {
	s := portfolioFixture(t)
	now := time.Now().UTC().Truncate(time.Second)
	hash := inventory.Use{Algorithm: "SHA-256", Purpose: "digest", Path: "private-detail.js"}
	for _, id := range []int64{1, 3, 5} {
		if err := s.update(id, func(st *State) error {
			st.Status, st.Pending, st.NextReview = "complete", nil, now.Add(time.Hour)
			st.SHA, st.InventoryAt, st.LastReview = strings.Repeat("a", 40), now, now
			st.Report = inventory.Report{
				Coverage: inventory.Coverage{Attempted: 3, Completed: 2, Failed: 1, Unsupported: 4, Excluded: 5, TypeScript: 1},
				Uses:     []inventory.Use{hash}, Gaps: []string{"private-detail gap"},
				Findings: []inventory.Finding{{Description: "private-detail finding"}},
			}
			if id == 1 {
				st.Report.Uses = append(st.Report.Uses, hash,
					inventory.Use{Algorithm: "SHA-256", Purpose: "signature"},
					inventory.Use{Algorithm: "AES-GCM", Purpose: "encryption"},
					inventory.Use{API: "dynamic", Purpose: "digest"})
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	got := readPortfolio(t, s, inventoryURL, readerKey, http.StatusOK)
	want := []algorithmRow{
		{"AES-GCM", "encryption", 1, 1, []int64{1}},
		{"SHA-256", "digest", 3, 2, []int64{1, 3}},
		{"SHA-256", "signature", 1, 1, []int64{1}},
	}
	coverage := inventory.Coverage{Attempted: 6, Completed: 4, Failed: 2, Unsupported: 8, Excluded: 10, TypeScript: 2}
	if got.Current != 2 || got.Uses != 6 || got.Unresolved != 1 || got.Coverage != coverage || !reflect.DeepEqual(got.Algorithms, want) {
		t.Fatalf("unexpected current totals %+v", got)
	}
	if len(got.Repositories) != 2 || got.Repositories[0].ID != 1 || got.Repositories[1].ID != 3 {
		t.Fatal("repository order or isolation violated")
	}
	first := got.Repositories[0]
	if first.Freshness != "current" || first.Name != "example/interop" || first.SHA != strings.Repeat("a", 40) || !first.ScannedAt.Equal(now) || first.Uses != 5 || first.Unresolved != 1 || first.Gaps != 1 || first.Coverage.Completed != 2 {
		t.Fatalf("incomplete repository summary %+v", first)
	}
	if err := s.update(1, func(st *State) error {
		st.NextReview, st.Status = now.Add(-time.Hour), "inventory_failed"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.update(3, func(st *State) error {
		st.Disabled = true // Simulate a disabled row retaining an old report.
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	got = readPortfolio(t, s, inventoryURL, readerKey, http.StatusOK)
	if len(got.Repositories) != 2 || got.Stale != 1 || got.Disabled != 1 || got.Repositories[0].Freshness != "stale" || got.Repositories[1].Freshness != "disabled" {
		t.Fatalf("freshness not reported %+v", got)
	}
	if got.Uses != 0 || got.Unresolved != 0 || got.Coverage != (inventory.Coverage{}) || len(got.Algorithms) != 0 || got.Repositories[1].Uses != 0 || got.Repositories[1].SHA != "" {
		t.Fatal("stale or disabled data leaked into active inventory")
	}
}
