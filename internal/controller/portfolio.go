package controller

import (
	"cmp"
	"errors"
	"math"
	"net/http"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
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
	ScanState    string             `json:"scan_state"`
	ScanAge      *int64             `json:"scan_age_seconds,omitempty"`
	Health       string             `json:"adoption_health"`
	Metrics      maintenanceMetrics `json:"metrics"`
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
	Health       map[string]int      `json:"adoption_health"`
	ModelMonth   string              `json:"model_month_utc"`
	Metrics      maintenanceMetrics  `json:"metrics"`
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

// All dimensions are fixed by the controller. Never use free-form record,
// verifier, provider, group or suppression text as a label.
type maintenanceMetrics struct {
	AdvisorySamples int            `json:"public_advisory_samples"`
	AdvisorySeconds int64          `json:"public_advisory_review_seconds_total"`
	AdvisoryMean    *float64       `json:"mean_public_advisory_review_seconds"`
	Replays         int            `json:"public_pr_replays"`
	Duplicates      int            `json:"possible_duplicate_prs"`
	DuplicateRate   *float64       `json:"possible_duplicate_rate"`
	Backlog         int            `json:"backlog"`
	Urgent          int            `json:"urgent"`
	Open            int            `json:"open_actions"`
	Ready           int            `json:"ready"`
	ReadyRatio      *float64       `json:"ready_ratio"`
	Oldest          *int64         `json:"oldest_action_seconds,omitempty"`
	Holds           map[string]int `json:"hold_reasons"`
	Gates           gateTotals     `json:"gate_outcomes"`
	Spent           int64          `json:"spent_nanodollars"`
	Reserved        int64          `json:"reserved_nanodollars"`
}

type gateTotals struct {
	Pass   int `json:"pass"`
	Fail   int `json:"fail"`
	NotRun int `json:"not_run"`
}

func (m *maintenanceMetrics) finalize() {
	if m.AdvisorySamples > 0 {
		mean := float64(m.AdvisorySeconds) / float64(m.AdvisorySamples)
		m.AdvisoryMean = &mean
	}
	if m.Replays > 0 {
		rate := float64(m.Duplicates) / float64(m.Replays)
		m.DuplicateRate = &rate
	}
	if m.Backlog > 0 {
		ratio := float64(m.Ready) / float64(m.Backlog)
		m.ReadyRatio = &ratio
	}
}

func (m *maintenanceMetrics) add(row maintenanceMetrics) error {
	if row.Spent < 0 || row.Reserved < 0 || row.Spent > math.MaxInt64-m.Spent || row.Reserved > math.MaxInt64-m.Reserved {
		return errors.New("installation usage outside supported range")
	}
	m.Spent += row.Spent
	m.AdvisorySamples += row.AdvisorySamples
	m.AdvisorySeconds += row.AdvisorySeconds
	m.Replays += row.Replays
	m.Duplicates += row.Duplicates
	m.Reserved += row.Reserved
	m.Backlog += row.Backlog
	m.Urgent += row.Urgent
	m.Open += row.Open
	m.Ready += row.Ready
	m.Gates.Pass += row.Gates.Pass
	m.Gates.Fail += row.Gates.Fail
	m.Gates.NotRun += row.Gates.NotRun
	if row.Oldest != nil && (m.Oldest == nil || *row.Oldest > *m.Oldest) {
		m.Oldest = row.Oldest
	}
	for code, n := range row.Holds {
		m.Holds[code] += n
	}
	return nil
}

// Count the last observed functional result plus five checks for core work.
// An expired attestation cannot contribute passing checks or a ready action.
func (m *maintenanceMetrics) observe(st *State, r Record, now time.Time) {
	if r.Private || r.PrivateOnly || r.AdvisoryID != "" || r.Upstream != "" {
		return
	}
	switch r.State {
	case "validated", "ready-for-review", "investigate", "investigation-draft", "needs-review", "blocked", "cooldown", "deferred-limit":
	default:
		return
	}
	switch r.Delivery.State {
	case "closed", "merged", "human-adopted", "external-bot":
		return
	case "ready-for-review", "investigation-draft":
		if r.Delivery.Number > 0 {
			m.Open++
		}
	}
	m.Backlog++
	if r.Priority == "now" {
		m.Urgent++
	}
	if !r.FirstSeen.IsZero() && !now.Before(r.FirstSeen) {
		age := int64(now.Sub(r.FirstSeen) / time.Second)
		if m.Oldest == nil || age > *m.Oldest {
			m.Oldest = &age
		}
	}
	validated := r.Validation != nil && r.Validation.SourceSHA == st.SHA
	switch {
	case !validated:
		m.Gates.NotRun++
	case r.Validation.Passed:
		m.Gates.Pass++
	default:
		m.Gates.Fail++
	}
	core := r.Core != nil || r.Release != nil && r.Release.Scope == "core-library"
	if core {
		if r.Core == nil || r.Core.Issued.IsZero() || now.Before(r.Core.Issued) || !now.Before(r.Core.Expires) {
			m.Gates.NotRun += 5
		} else {
			c := r.Core.Checks
			for _, v := range []string{c.KnownAnswer, c.Negative, c.Differential, c.ConstantTime, c.PatchReview} {
				switch v {
				case "pass":
					m.Gates.Pass++
				case "fail":
					m.Gates.Fail++
				default:
					m.Gates.NotRun++
				}
			}
		}
	}
	switch {
	case r.State == "cooldown":
		m.Holds["cooldown"]++
	case r.State == "deferred-limit":
		m.Holds["pr_limit"]++
	case r.ModelState == "deferred_budget" && !validated:
		m.Holds["budget"]++
	case r.ChargePending && !validated:
		m.Holds["pending_charge"]++
	case !validated && r.ModelState != "":
		m.Holds["model_review"]++
	case !validated || !r.Validation.Passed:
		m.Holds["validation"]++
	case core && !r.coreEligible(st, now):
		m.Holds["core_verification"]++
	case r.Impact.Blocked:
		m.Holds["impact"]++
	case r.State == "ready-for-review" && r.Delivery.State == r.State && r.Delivery.Number > 0 && len(r.Delivery.Head) == 40 && r.Evidence == "fix-validated":
		m.Ready++
	default:
		m.Holds["review"]++
	}
}

func (row *repositorySummary) health(st *State, now time.Time) {
	row.Health, row.ScanState = row.Freshness, row.Freshness
	if st.Disabled {
		return
	}
	if !st.InventoryAt.IsZero() && !st.InventoryAt.After(now) {
		age := int64(now.Sub(st.InventoryAt) / time.Second)
		row.ScanAge = &age
	}
	switch {
	case st.Running:
		row.ScanState = "running"
	case len(st.Pending) > 0:
		row.ScanState = "queued"
	case st.Status == "config_invalid":
		row.ScanState = "config_invalid"
	case st.Status == "inventory_failed" || st.Status == "snapshot_failed":
		row.ScanState = "failed"
	case row.Freshness == "current":
		row.ScanState = "complete"
		for _, rec := range st.Records {
			row.Metrics.observe(st, rec, now)
		}
		row.Metrics.finalize()
		switch {
		case row.Coverage.Completed == 0 || row.Coverage.Failed > 0 || st.Report.ContextsTruncated:
			row.Health = "incomplete"
		case row.Metrics.Ready < row.Metrics.Backlog:
			row.Health = "attention"
		default:
			row.Health = "healthy"
		}
	}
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
	p.Health = map[string]int{}
	p.ModelMonth = p.AsOf.Format("2006-01")
	p.Metrics.Holds = map[string]int{}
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
			row.Metrics.Holds = map[string]int{}
			if !st.Disabled {
				row.Name, row.SHA, row.ScannedAt = g.Name, st.SHA, st.InventoryAt
				row.Metrics.Spent, row.Metrics.Reserved, err = model.UsageIn(tx, g.ID, p.AsOf)
				if err != nil {
					return err
				}
				history, err := auditEntries(tx, g.ID, p.AsOf)
				if err != nil {
					return err
				}
				for _, entry := range history {
					if entry.AdvisorySeconds != nil {
						row.Metrics.AdvisorySamples++
						row.Metrics.AdvisorySeconds += *entry.AdvisorySeconds
					}
					row.Metrics.Replays += entry.Replays
					row.Metrics.Duplicates += entry.Duplicates
				}
				row.Metrics.finalize()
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
			row.health(&st, p.AsOf)
			p.Health[row.Health]++
			if err := p.Metrics.add(row.Metrics); err != nil {
				return err
			}
			p.Repositories = append(p.Repositories, row)
		}
		return nil
	})
	if err != nil {
		return portfolio{}, err
	}
	p.Metrics.finalize()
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
