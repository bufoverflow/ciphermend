package controller

import (
	"cmp"
	"errors"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	bolt "go.etcd.io/bbolt"
)

// PortfolioGrant confers read access only to the installation summary.
type PortfolioGrant struct {
	Installation int64  `json:"installation_id"`
	TokenEnv     string `json:"api_token_env"`
}

func (s *Service) registerReaders(tokens map[string]bool) error {
	s.readers = make(map[int64]string)
	enrolled := make(map[int64]bool)
	for _, g := range s.Grants {
		enrolled[g.Installation] = true
	}
	for _, grant := range s.C.Portfolios {
		token := os.Getenv(grant.TokenEnv)
		if !enrolled[grant.Installation] || s.readers[grant.Installation] != "" || len(token) < 24 || tokens[token] {
			return errors.New("expected a unique installation inventory credential and an enrolled installation")
		}
		tokens[token] = true
		s.readers[grant.Installation] = token
	}
	return nil
}

type repositorySummary struct {
	ID           int64              `json:"id"`
	Name         string             `json:"name,omitempty"`
	SHA          string             `json:"source_sha,omitempty"`
	ScannedAt    time.Time          `json:"scanned_at,omitzero"`
	Freshness    string             `json:"freshness"`
	Coverage     inventory.Coverage `json:"coverage"`
	Uses         int                `json:"uses"`
	Unresolved   int                `json:"unresolved"`
	Gaps         int                `json:"gaps"`
	Dependencies int                `json:"dependencies"`
}
type usageKey struct {
	Algorithm string `json:"algorithm"`
	Purpose   string `json:"purpose"`
}
type usageTotal struct {
	usageKey
	Uses         int     `json:"uses"`
	Repositories int     `json:"repositories"`
	IDs          []int64 `json:"repository_ids"`
}
type portfolio struct {
	Installation int64               `json:"installation_id"`
	AsOf         time.Time           `json:"as_of"`
	Repositories []repositorySummary `json:"repositories"`
	Algorithms   []usageTotal        `json:"algorithms"`
	Coverage     inventory.Coverage  `json:"coverage"`
	Uses         int                 `json:"uses"`
	Unresolved   int                 `json:"unresolved"`
	Stale        int                 `json:"stale"`
	Disabled     int                 `json:"disabled"`
	Unscanned    int                 `json:"unscanned"`
	Current      int                 `json:"current"`
}

func (st *State) freshness(now time.Time) string {
	switch {
	case st.Disabled:
		return "disabled"
	case st.SHA == "":
		return "unscanned"
	case st.Report.Registry != nil && !now.Before(st.Report.Registry.Expires):
		return "stale"
	case st.InventoryAt.IsZero(), st.InventoryAt.After(now), st.Running, len(st.Pending) > 0, !st.NextReview.IsZero() && !st.NextReview.After(now):
		return "stale"
	}
	switch st.Status {
	case "complete", "needs-review", "deferred_budget":
		return "current"
	}
	return "stale"
}

// Read only active grants in one snapshot. Never expose stored paths, evidence,
// worker data, suppression reasons or raw snippets to an installation reader.
func (s *Service) installationInventory(id int64) (portfolio, error) {
	p := portfolio{Installation: id, AsOf: time.Now().UTC(), Repositories: []repositorySummary{}, Algorithms: []usageTotal{}}
	totals := make(map[usageKey]*usageTotal)
	err := s.DB.View(func(tx *bolt.Tx) error {
		for _, g := range s.Grants {
			if g.Installation != id || g.MirrorFor != 0 {
				continue
			}
			st, err := read(tx, g.ID)
			if err != nil || st.ID != g.ID || st.Installation != id || st.Name != g.Name {
				return errors.New("inconsistent repository enrollment")
			}
			row := repositorySummary{ID: g.ID, Freshness: st.freshness(p.AsOf)}
			if !st.Disabled {
				row.Name, row.SHA, row.ScannedAt = g.Name, st.SHA, st.InventoryAt
			}
			switch row.Freshness {
			case "disabled":
				p.Disabled++
			case "unscanned":
				p.Unscanned++
			case "stale":
				p.Stale++
			case "current":
				p.Current++
				r := st.Report
				row.Coverage, row.Uses, row.Gaps, row.Dependencies = r.Coverage, len(r.Uses), len(r.Gaps), len(r.Dependencies)
				p.Coverage.Attempted += r.Coverage.Attempted
				p.Coverage.Completed += r.Coverage.Completed
				p.Coverage.Unsupported += r.Coverage.Unsupported
				p.Coverage.Failed += r.Coverage.Failed
				p.Coverage.Excluded += r.Coverage.Excluded
				p.Coverage.TypeScript += r.Coverage.TypeScript
				seen := map[usageKey]bool{}
				for _, u := range r.Uses {
					if u.Algorithm == "" {
						row.Unresolved++
						continue
					}
					k := usageKey{u.Algorithm, u.Purpose}
					v := totals[k]
					if v == nil {
						v = &usageTotal{usageKey: k}
						totals[k] = v
					}
					v.Uses++
					if !seen[k] {
						v.Repositories++
						v.IDs = append(v.IDs, g.ID)
						seen[k] = true
					}
				}
				p.Uses += row.Uses
				p.Unresolved += row.Unresolved
			}
			p.Repositories = append(p.Repositories, row)
		}
		return nil
	})
	if err != nil {
		return portfolio{}, err
	}
	for _, v := range totals {
		slices.Sort(v.IDs)
		p.Algorithms = append(p.Algorithms, *v)
	}
	slices.SortFunc(p.Algorithms, func(a, b usageTotal) int {
		return cmp.Or(cmp.Compare(a.Algorithm, b.Algorithm), cmp.Compare(a.Purpose, b.Purpose))
	})
	slices.SortFunc(p.Repositories, func(a, b repositorySummary) int { return cmp.Compare(a.ID, b.ID) })
	return p, nil
}

func (s *Service) portfolioAPI(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || len(r.Header.Values("Authorization")) != 1 || !authorized(r, s.readers[id]) {
		fail(w, 403, "forbidden")
		return
	}
	p, err := s.installationInventory(id)
	if err != nil {
		fail(w, 500, "inventory_unavailable")
		return
	}
	respond(w, 200, p)
}
