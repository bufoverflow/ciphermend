// Package controller coordinates one durable writer and disposable validators.
package controller

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/gates"
	"github.com/bufoverflow/ciphermend/internal/impact"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/vault"
	"github.com/bufoverflow/ciphermend/internal/worker"
	bolt "go.etcd.io/bbolt"
)

type Settings struct {
	Paused      bool                     `json:"paused,omitempty"`
	Registry    string                   `json:"registry_file,omitempty"`
	RegistryKey string                   `json:"registry_public_key,omitempty"`
	Portfolios  []PortfolioGrant         `json:"portfolios,omitempty"`
	AppID       int64                    `json:"app_id"`
	BaseURL     string                   `json:"public_url"`
	Workflow    string                   `json:"workflow_ref"`
	Image       string                   `json:"image"`
	JSImage     string                   `json:"js_image"`
	PythonImage string                   `json:"python_image,omitempty"`
	OSVURL      string                   `json:"osv_url"`
	Catalog     string                   `json:"catalog_file"`
	NPMCatalog  string                   `json:"npm_catalog_file"`
	Profiles    map[string]model.Profile `json:"profiles"`
	Grants      []Grant                  `json:"repositories"`
}
type Grant struct {
	Releases      bool   `json:"prepare_releases,omitempty"`
	Severity      string `json:"release_severity,omitempty"`
	AllowPrivate  bool   `json:"allow_private,omitempty"`
	MirrorFor     int64  `json:"mirror_for,omitempty"`
	MirrorID      int64  `json:"private_mirror_id,omitempty"`
	cache         *inventory.SourceCache
	CoreVerifier  string `json:"core_verifier_key,omitempty"`
	CoreEvidence  string `json:"core_evidence_file,omitempty"`
	Goals         string `json:"goals_file,omitempty"`
	goals         []repair.Goal
	ID            int64        `json:"id"`
	Installation  int64        `json:"installation_id"`
	Name          string       `json:"name"`
	Ceiling       config.Money `json:"max_monthly_usd"`
	Profile       string       `json:"profile"`
	Recipes       string       `json:"recipes_file"`
	AllowActions  bool         `json:"allow_actions"`
	AllowHosted   bool         `json:"allow_hosted"`
	Publish       bool         `json:"publish"`
	TokenEnv      string       `json:"api_token_env"`
	token         string
	providerToken string
	recipes       []repair.Recipe
}
type Remote interface {
	Snapshot(context.Context, string) (string, error)
	Head(context.Context) (string, error)
	DefaultBranch() string
	Check(context.Context, string, string, string) error
	Publish(context.Context, forge.Proposal) (forge.Delivery, error)
	Invalidate(context.Context, int, string) error
	Dispatch(context.Context, string, string, map[string]string) (int64, error)
}
type Service struct {
	nativeSHA   string
	beforeSend  func(context.Context) error
	readers     map[int64]string
	DB          *bolt.DB
	C           Settings
	Secret      []byte
	Catalog     []byte
	NPMCatalog  []byte
	Grants      map[int64]Grant
	ModelClient *http.Client
	Remote      func(context.Context, Grant) (Remote, error)
	Run         func(context.Context, string, worker.Job) (worker.Result, error)
	Verify      func(context.Context, string, worker.Identity) error
	jobs        sync.Map
	active      sync.Map
}
type Record struct {
	PrivateOnly    bool                `json:"private_destination,omitempty"`
	Private        bool                `json:"private,omitempty"`
	Upstream       string              `json:"upstream_draft,omitempty"`
	AdvisoryID     string              `json:"draft_advisory_id,omitempty"`
	ContractReview string              `json:"contract_review,omitempty"`
	Recreate       bool                `json:"recreate,omitempty"`
	FirstSeen      time.Time           `json:"first_seen,omitzero"`
	Priority       string              `json:"priority,omitempty"`
	Group          string              `json:"group,omitempty"`
	Core           *gates.Report       `json:"core_gates,omitempty"`
	Release        *repair.ReleasePlan `json:"release_plan,omitempty"`
	Program        string              `json:"generated_program,omitempty"`
	Recommendation *repair.Guidance    `json:"recommendation,omitempty"`
	RequestedModel string              `json:"requested_model,omitempty"`
	ReportedModel  string              `json:"reported_model,omitempty"`
	ChargePending  bool                `json:"charge_pending,omitempty"`
	Impact         impact.Report       `json:"impact"`
	Key            string              `json:"key"`
	FindingID      string              `json:"finding_id"`
	Related        []string            `json:"related,omitempty"`
	Basis          string              `json:"basis_digest"`
	Evidence       string              `json:"evidence"`
	State          string              `json:"state"`
	Reason         string              `json:"reason,omitempty"`
	Notes          string              `json:"release_notes,omitempty"`
	ModelNote      string              `json:"model_note,omitempty"`
	ModelState     string              `json:"model_state,omitempty"`
	Validation     *worker.Result      `json:"validation,omitempty"`
	Delivery       forge.Delivery      `json:"delivery"`
}
type State struct {
	AdvisoryQueued    time.Time           `json:"public_advisory_queued,omitzero"`
	AdvisoryActive    time.Time           `json:"public_advisory_active,omitzero"`
	Prepared          map[string]Prepared `json:"prepared_releases,omitempty"`
	Drafts            map[string]string   `json:"advisory_deliveries,omitempty"`
	modelFindings     int
	InventoryAt       time.Time                `json:"inventory_at,omitzero"`
	ID                int64                    `json:"id"`
	Installation      int64                    `json:"installation_id"`
	Name              string                   `json:"name"`
	Disabled          bool                     `json:"disabled"`
	Running           bool                     `json:"running"`
	Fence             uint64                   `json:"fence"`
	Pending           []string                 `json:"pending"`
	Current           []string                 `json:"current"`
	Attempts          int                      `json:"attempts"`
	Status            string                   `json:"status"`
	NextAttempt       time.Time                `json:"next_attempt"`
	NextReview        time.Time                `json:"next_review"`
	LastReview        time.Time                `json:"last_review"`
	LastCompletedDeep time.Time                `json:"last_completed_deep"`
	Deferred          bool                     `json:"deferred"`
	Config            config.Config            `json:"config"`
	SHA               string                   `json:"source_sha"`
	Policy            string                   `json:"policy_digest"`
	Report            inventory.Report         `json:"report"`
	Records           map[string]Record        `json:"records"`
	Suppressions      map[string]config.Ignore `json:"suppressions,omitempty"`
}

var repoBucket = []byte("repos-v1")
var events = []byte("events-v1")
var errRevoked = errors.New("repository job revoked")

func idKey(i int64) []byte { return []byte(strconv.FormatInt(i, 10)) }
func read(tx *bolt.Tx, id int64) (State, error) {
	var st State
	b := tx.Bucket(repoBucket)
	if b == nil || b.Get(idKey(id)) == nil {
		return st, os.ErrNotExist
	}
	data, err := vault.Open(tx, repoBucket, idKey(id), b.Get(idKey(id)))
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(data, &st)
	return st, err
}
func write(tx *bolt.Tx, st State) error {
	b, err := tx.CreateBucketIfNotExists(repoBucket)
	if err != nil {
		return err
	}
	v, err := json.Marshal(st)
	if err != nil {
		return err
	}
	v, err = vault.Seal(tx, repoBucket, idKey(st.ID), v)
	if err != nil {
		return err
	}
	return b.Put(idKey(st.ID), v)
}
func (s *Service) load(id int64) (st State, err error) {
	err = s.DB.View(func(tx *bolt.Tx) error { var e error; st, e = read(tx, id); return e })
	return
}
func (s *Service) update(id int64, f func(*State) error) error {
	return s.DB.Update(func(tx *bolt.Tx) error {
		st, err := read(tx, id)
		if err != nil {
			return err
		}
		if err = f(&st); err != nil {
			return err
		}
		return write(tx, st)
	})
}
func (st *State) enqueue(reason string) {
	if st.Disabled {
		return
	}
	if !slices.Contains(st.Pending, reason) {
		st.Pending = append(st.Pending, reason)
	}
	if !st.Running {
		st.Status = "queued"
	}
}
func (s *Service) Init(client *forge.Client) error {
	if len(s.Secret) < 24 {
		return errors.New("webhook secret must contain at least 24 bytes")
	}
	if s.Run == nil {
		s.Run = worker.Run
	}
	if s.Verify == nil {
		s.Verify = worker.VerifyOIDC
	}
	if s.Remote == nil {
		if client == nil {
			return errors.New("missing GitHub App client")
		}
		s.Remote = func(ctx context.Context, g Grant) (Remote, error) {
			return client.Installation(ctx, g.Installation, g.ID, g.Name)
		}
	}
	s.Grants = map[int64]Grant{}
	if s.C.Catalog != "" {
		data, e := os.ReadFile(s.C.Catalog)
		if e != nil {
			return e
		}
		s.Catalog = data
		if s.C.OSVURL != "" {
			return errors.New("use a catalog or OSV service, not both")
		}
	}
	if s.C.NPMCatalog != "" {
		data, err := os.ReadFile(s.C.NPMCatalog)
		if err != nil {
			return err
		}
		s.NPMCatalog = data
	}
	pin := regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,254}@sha256:[0-9a-f]{64}$`)
	if s.C.Image == "" && s.C.JSImage == "" && s.C.PythonImage == "" || s.C.PythonImage != "" && !pin.MatchString(s.C.PythonImage) || s.C.Image != "" && !pin.MatchString(s.C.Image) || s.C.JSImage != "" && !pin.MatchString(s.C.JSImage) {
		return errors.New("expected a digest-pinned validation image")
	}
	stateKey := os.Getenv("CIPHERMEND_STATE_KEY")
	if stateKey == string(s.Secret) {
		return errors.New("state encryption key cannot be used as a webhook credential")
	}
	tokens := map[string]bool{string(s.Secret): true, stateKey: true}
	for name, p := range s.C.Profiles {
		if name == "offline" || name == "" || p.Validate() != nil || os.Getenv(p.TokenEnv) == "" || os.Getenv(p.TokenEnv) == stateKey || os.Getenv(p.TokenEnv) == string(s.Secret) {
			return errors.New("invalid model profile")
		}
		tokens[os.Getenv(p.TokenEnv)] = true
	}
	providerOwners := map[string]int64{}
	for _, g := range s.C.Grants {
		g.cache = new(inventory.SourceCache)
		g.token = os.Getenv(g.TokenEnv)
		if s.nativeSHA != "" {
			// The one-shot runner never serves HTTP or exposes an API token.
			g.token = repair.ID()
		}
		if g.ID <= 0 || g.Installation <= 0 || g.Profile == "" || strings.Count(g.Name, "/") != 1 || len(g.token) < 24 || tokens[g.token] || s.Grants[g.ID].ID != 0 {
			return errors.New("invalid or duplicate repository grant or missing unique API token")
		}
		tokens[g.token] = true
		if _, e := g.Ceiling.Nanos(); e != nil {
			return e
		}
		if profile, ok := s.C.Profiles[g.Profile]; ok {
			g.providerToken = os.Getenv(profile.TokenEnv)
			if previous := providerOwners[g.providerToken]; previous != 0 && previous != g.Installation {
				return errors.New("provider credentials must be isolated by installation")
			}
			providerOwners[g.providerToken] = g.Installation
		} else if g.Profile != "offline" {
			return errors.New("unregistered model profile")
		}
		origin, parseErr := url.Parse(s.C.BaseURL)
		if g.AllowActions && (parseErr != nil || origin.Hostname() == "" || s.C.BaseURL != "https://"+origin.Host || !regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+/\.github/workflows/[a-zA-Z0-9_.-]+\.ya?ml@[a-f0-9]{40}$`).MatchString(s.C.Workflow)) {
			return errors.New("Actions requires an HTTPS controller and pinned reusable workflow")
		}
		if g.Recipes != "" {
			b, e := os.ReadFile(g.Recipes)
			if e != nil {
				return e
			}
			g.recipes, e = repair.Load(b)
			if e != nil {
				return e
			}
		}
		if g.Goals != "" {
			b, e := os.ReadFile(g.Goals)
			if e != nil {
				return e
			}
			g.goals, e = repair.LoadGoals(b)
			if e != nil {
				return e
			}
		}
		s.Grants[g.ID] = g
	}
	if err := s.registerReaders(tokens); err != nil {
		return err
	}
	return s.DB.Update(func(tx *bolt.Tx) error {
		for id, g := range s.Grants {
			st, e := read(tx, id)
			if (errors.Is(e, os.ErrNotExist) || e == nil && st.Installation != g.Installation) && model.HasHistory(tx, id) {
				return errors.New("cannot reassign an existing model ledger across installations")
			}
			if errors.Is(e, os.ErrNotExist) || e == nil && (st.Installation != g.Installation || st.Name != g.Name) {
				if err := clearAudit(tx, id); err != nil {
					return err
				}
				if err := model.PurgeResponses(tx, id); err != nil {
					return err
				}
				st = State{ID: id, Installation: g.Installation, Name: g.Name, Config: config.Defaults(), Records: map[string]Record{}}
			} else if e != nil {
				return e
			}
			if g.MirrorFor != 0 {
				if err := clearAudit(tx, id); err != nil {
					return err
				}
			}
			st.requeueAdvisory()
			st.Running = false
			st.Fence++
			st.enqueue("startup")
			if e = write(tx, st); e != nil {
				return e
			}
		}
		return nil
	})
}
func (s *Service) Start(ctx context.Context) {
	if s.C.Paused {
		<-ctx.Done()
		return
	}
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	var wg sync.WaitGroup
	defer wg.Wait()
	slots := make(chan struct{}, 4)
	var nextRegistryCheck time.Time
	var revision string
	var checked bool
	for {
		if s.C.Registry != "" && time.Now().After(nextRegistryCheck) {
			now := time.Now().UTC()
			latest := s.registryRevision(now)
			if checked && latest != revision {
				for id := range s.Grants {
					if err := s.update(id, func(cur *State) error {
						if !cur.Disabled {
							cur.enqueue("registry")
						}
						return nil
					}); err != nil {
						slog.Error("registry scheduling failed", "repository", id)
					}
				}
			}
			checked = true
			revision = latest
			nextRegistryCheck = now.Add(time.Minute)
		}
		for id, g := range s.Grants {
			if ctx.Err() != nil {
				return
			}
			if _, running := s.active.Load(id); running {
				continue
			}
			if len(slots) == cap(slots) {
				break
			}
			st, e := s.load(id)
			if e != nil || st.Disabled || st.Running {
				continue
			}
			now := time.Now().UTC()
			if st.NextAttempt.After(now) {
				continue
			}
			daily := !st.InventoryAt.IsZero() && !now.Before(st.InventoryAt.Add(24*time.Hour)) && (st.LastReview.IsZero() || !now.Before(st.LastReview.Add(24*time.Hour)))
			due := !st.NextReview.IsZero() && !st.NextReview.After(now)
			reset := st.Deferred && now.Format("2006-01") != st.LastReview.UTC().Format("2006-01")
			expired := g.Publish && st.reviewExpired(now)
			if len(st.Pending) == 0 && !due && !reset && !expired && !daily {
				continue
			}
			e = s.update(id, func(cur *State) error {
				if cur.Disabled || cur.Running {
					return errRevoked
				}
				if due {
					cur.enqueue("scheduled")
					cur.NextReview = cur.Config.Reviews.Deep.Next(now)
				}
				if daily {
					cur.enqueue("daily")
				}
				if expired {
					cur.enqueue("review-expired")
				}
				if reset {
					cur.enqueue("budget-reset")
				}
				cur.Fence++
				cur.Running = true
				cur.Status = "running"
				cur.Current = cur.Pending
				cur.Pending = nil
				cur.AdvisoryActive, cur.AdvisoryQueued = cur.AdvisoryQueued, time.Time{}
				st = *cur
				return nil
			})
			if e != nil {
				continue
			}
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				jobCtx, cancel := context.WithTimeout(ctx, 45*time.Minute)
				defer cancel()
				s.active.Store(id, cancel)
				defer s.active.Delete(id)
				if !s.live(&st) {
					return
				}
				err := s.review(jobCtx, g, &st)
				if err != nil {
					slog.Warn("review incomplete", "repository", id, "stage", st.Status, "error_type", fmt.Sprintf("%T", err))
				}
				if e := s.finish(st, err); e != nil && !errors.Is(e, errRevoked) {
					slog.Error("state persistence failed", "repository", id)
				}
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
func (s *Service) finish(local State, problem error) error {
	return s.DB.Update(func(tx *bolt.Tx) error {
		prev, e := read(tx, local.ID)
		if e != nil {
			return e
		}
		now := &prev
		if now.Fence != local.Fence || now.Disabled {
			return errRevoked
		}
		local.Pending = now.Pending
		local.AdvisoryQueued = now.AdvisoryQueued
		local.Drafts = now.Drafts
		local.Suppressions = now.Suppressions
		local.Running = false
		t := time.Now().UTC()
		local.LastReview = t
		if problem != nil {
			local.Attempts++
			if local.Attempts < 4 && local.Status != "config_invalid" {
				for _, reason := range local.Current {
					local.enqueue(reason)
				}
				local.NextAttempt = t.Add((1 << local.Attempts) * time.Minute)
				local.Status = "retry_pending"
			} else {
				local.NextAttempt = time.Time{}
				local.Attempts = 0
			}
		} else {
			local.Attempts = 0
			local.NextAttempt = time.Time{}
			if !local.Deferred && slices.Contains(local.Current, "scheduled") && local.Status == "complete" {
				local.LastCompletedDeep = t
			}
		}
		completed := problem == nil && (local.Status == "complete" || local.Status == "needs-review")
		if !completed {
			local.requeueAdvisory()
		}
		local.Current = nil
		if local.NextReview.IsZero() && local.Config.Reviews.Deep.Enabled {
			local.NextReview = local.Config.Reviews.Deep.Next(t)
		}
		if g, ok := s.Grants[local.ID]; ok && g.MirrorFor == 0 {
			entry := auditSummary(local, t)
			if completed {
				entry.observeReview(prev, local)
			}
			if err := appendAudit(tx, local, entry); err != nil {
				return err
			}
		}
		local.AdvisoryActive = time.Time{}
		return write(tx, local)
	})
}
func (s *Service) live(st *State) bool {
	cur, err := s.load(st.ID)
	return !s.C.Paused && err == nil && !cur.Disabled && cur.Fence == st.Fence
}
func (s *Service) cancel(id int64) {
	if v, ok := s.active.Load(id); ok {
		v.(context.CancelFunc)()
	}
}
