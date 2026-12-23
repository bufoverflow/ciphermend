package controller

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/runnerllm"
)

const goValidator = "docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f"

var actionSHA = regexp.MustCompile("^[0-9a-f]{40}$")
var localJS = regexp.MustCompile("^localhost/ciphermend-js@sha256:[0-9a-f]{64}$")

// Only the pinned reusable workflow supplies these parameters. A checkout
// cannot pick a provider endpoint, credential, billing rate, or execution host.
func actionsService(get func(string) string) (*Service, error) {
	id, err := strconv.ParseInt(get("GITHUB_REPOSITORY_ID"), 10, 64)
	event, sha := get("GITHUB_EVENT_NAME"), get("GITHUB_SHA")
	if err != nil || id <= 0 || get("GITHUB_ACTIONS") != "true" || get("GITHUB_SERVER_URL") != "https://github.com" || !actionSHA.MatchString(sha) ||
		(event != "workflow_dispatch" && event != "schedule") || (get("CIPHERMEND_INITIALIZE") == "true" && event != "workflow_dispatch") {
		return nil, errors.New("expected a GitHub.com default-branch review job")
	}
	g := Grant{ID: id, Installation: id, Name: get("GITHUB_REPOSITORY"), Profile: get("CIPHERMEND_PROVIDER"), Ceiling: config.Money(get("CIPHERMEND_MONTHLY_USD")), Publish: true, AllowHosted: true}
	limit, err := g.Ceiling.Nanos()
	if err != nil || (g.Profile == "offline") != (limit == 0) {
		return nil, errors.New("use 0.00 for offline reviews and a positive monthly ceiling for model reviews")
	}
	image := get("CIPHERMEND_JS_IMAGE")
	if !localJS.MatchString(image) {
		return nil, errors.New("missing trusted JavaScript validator")
	}
	settings := Settings{JSImage: image, Grants: []Grant{g}, Profiles: map[string]model.Profile{}}
	if get("CIPHERMEND_OSV") == "true" {
		if g.Profile == "runner-qwen" {
			return nil, errors.New("local model supports typed digest reviews only")
		}
		settings.OSVURL = "https://api.osv.dev"
		// The job works in the pinned operator checkout. The catalog
		// must match the packages preloaded in the offline validator.
		settings.NPMCatalog = "tools/js-image/packages.json"
		settings.Image = goValidator
	}
	s := &Service{Secret: []byte(repair.ID()), C: settings, nativeSHA: sha}
	key := get("CIPHERMEND_MODEL_KEY")
	switch g.Profile {
	case "offline":
		if key != "" {
			return nil, errors.New("offline jobs must not receive a model key")
		}
	case "runner-qwen":
		socket := filepath.Join(get("RUNNER_TEMP"), "ciphermend-inference", "socket", "inference.sock")
		if !filepath.IsAbs(socket) || key == "" {
			return nil, errors.New("invalid local inference environment")
		}
		s.C.Profiles[g.Profile] = runnerllm.Profile()
		s.ModelClient = &http.Client{Transport: runnerllm.Transport(socket)}
	default:
		p, e := model.OnboardingProfile(g.Profile)
		if e != nil {
			return nil, errors.New("unknown model provider")
		}
		if key == "" || key == get("CIPHERMEND_REVIEW_KEY") || key == get("GITHUB_TOKEN") {
			return nil, errors.New("set a separate provider API key in Actions secrets")
		}
		s.C.Profiles[g.Profile] = p
	}
	return s, nil
}

// ReviewActions runs a single serialized review. It starts no listener,
// dispatches no external workers and holds no GitHub App signing key.
func ReviewActions(ctx context.Context, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Minute)
	defer cancel()
	s, err := actionsService(os.Getenv)
	if err != nil {
		return err
	}
	g := s.C.Grants[0]
	client, err := forge.NewActions(os.Getenv("GITHUB_TOKEN"), g.ID, g.Name)
	if err != nil {
		return err
	}
	repo, err := client.Installation(ctx, g.ID, g.ID, g.Name)
	if err != nil {
		return fmt.Errorf("verify Actions repository access: %w", err)
	}
	if os.Getenv("GITHUB_REF") != "refs/heads/"+repo.DefaultBranch() {
		return forge.ErrStale
	}
	head, err := repo.Head(ctx)
	if err != nil {
		return err
	}
	if head != s.nativeSHA {
		return forge.ErrStale
	}
	dir, err := os.MkdirTemp("", "ciphermend-state-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cp, err := openCheckpoint(ctx, repo, dir, g.ID, os.Getenv("CIPHERMEND_REVIEW_KEY"), os.Getenv("CIPHERMEND_INITIALIZE") == "true")
	if err != nil {
		return fmt.Errorf("read review state: %w", err)
	}
	defer cp.db.Close()
	s.Remote = func(context.Context, Grant) (Remote, error) { return repo, nil }
	return s.runActions(ctx, cp, out)
}

func (s *Service) runActions(ctx context.Context, cp *checkpoint, out io.Writer) error {
	s.DB = cp.db
	s.beforeSend = cp.save
	if err := s.Init(nil); err != nil {
		return err
	}
	id := s.C.Grants[0].ID
	g := s.Grants[id]
	st, err := s.load(id)
	if err != nil {
		return err
	}
	if st.Disabled {
		return errRevoked
	}
	if cp.head == "" {
		if err = cp.save(ctx); err != nil {
			return fmt.Errorf("initialize review state: %w", err)
		}
	}
	st.Current = []string{"scheduled"}
	st.Pending = nil
	err = s.review(ctx, g, &st)
	if e := s.finish(st, err); e != nil {
		return e
	}
	if e := cp.save(ctx); e != nil {
		return fmt.Errorf("persist review state: %w", e)
	}
	fmt.Fprintf(out, "Ciphermend %s at %s. Inspected %d files, found %d cryptographic uses and considered %d repairs.\n", st.Status, s.nativeSHA, st.Report.Coverage.Completed, len(st.Report.Uses), len(st.Records))
	pending := false
	for _, rec := range st.Records {
		destination := "No PR"
		if rec.Delivery.Number > 0 {
			destination = fmt.Sprintf("PR #%d", rec.Delivery.Number)
		} else if rec.Delivery.State == "pending-pr" {
			destination = "Pending PR at commit " + rec.Delivery.Head
		}
		fmt.Fprintf(out, "Repair %s. %s, validation passed %t, model %s, contract %s.\n\n", rec.State, destination, rec.Validation != nil && rec.Validation.Passed, rec.ModelState, rec.ContractReview)
		pending = pending || rec.ChargePending || rec.ModelState == "provider_unavailable"
	}
	limit, _ := st.Config.Budget.Monthly.Nanos()
	budget, e := (model.Ledger{DB: s.DB}).Status(id, limit, time.Now())
	if e != nil {
		return e
	}
	fmt.Fprintf(out, "Model budget %s UTC. Limit $%.2f, charged $%.9f, reserved $%.9f.\n", budget.Month, float64(budget.Limit)/1e9, float64(budget.Spent)/1e9, float64(budget.Reserved)/1e9)
	if err != nil {
		// Never forward repository-controlled error text to the runner log.
		var api *forge.APIError
		if errors.As(err, &api) {
			return fmt.Errorf("GitHub review failed (%s): %w. Check Actions permissions for creating PRs", st.Status, api)
		}
		return fmt.Errorf("review failed during %s", st.Status)
	}
	if pending || budget.Suspended || budget.Reserved != 0 {
		return errors.New("model billing or response unresolved. Review provider receipts before retrying")
	}
	return nil
}
