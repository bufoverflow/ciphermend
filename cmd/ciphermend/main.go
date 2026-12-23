// Command ciphermend scans checkouts or runs the GitHub App controller.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/controller"
	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/impact"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/registry"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/vault"
	"github.com/bufoverflow/ciphermend/internal/worker"
	bolt "go.etcd.io/bbolt"
)

const usage = `ciphermend <command> [flags]
  init       generate repository policy and a pinned GitHub Actions workflow
  review     run the trusted GitHub Actions review job
  verify-backup   check a stopped controller snapshot without modifying it
  doctor     check local configuration and scan coverage without publishing
  scan       inventory a local checkout and plan reviewed repairs
  validate   run planned repairs locally in an isolated Docker worker
  npm-catalog  fetch public registry metadata for explicit package@version pins
  serve      run the GitHub App controller
  reconcile  settle a model operation from a verified usage receipt (offline)
Use <command> -help for flags.`
const standardImage = "docker.io/library/golang@sha256:c268a04d59aea0b180ed9946a658cfab9e7b3391dc90eed6e4969ccff98c851f"

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := execute(ctx, os.Args[1:], os.Stdout); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func execute(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	switch args[0] {
	case "init":
		return initReview(fs, args[1:], out)
	case "review":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() != 0 {
			return errors.New("review takes no arguments")
		}
		return controller.ReviewActions(ctx, out)
	case "verify-backup":
		return verifyBackup(fs, args[1:], out)
	case "doctor":
		return doctor(ctx, fs, args[1:], out)
	case "serve":
		return serve(ctx, fs, args[1:])
	case "reconcile":
		return reconcile(fs, args[1:])
	case "scan", "validate":
		return local(ctx, fs, args[1:], out, worker.Run)
	case "npm-catalog":
		fs.Usage = func() {
			fmt.Fprintln(fs.Output(), "Usage: ciphermend npm-catalog package@version [package@version ...]")
		}
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		data, err := inventory.FetchNPMCatalog(ctx, nil, fs.Args())
		if err != nil {
			return err
		}
		_, err = out.Write(append(data, '\n'))
		return err
	case "-h", "--help", "help":
		_, e := fmt.Fprintln(out, usage)
		return e
	default:
		return errors.New(usage)
	}
}

type proposal struct {
	ReleasePlan    repair.ReleasePlan `json:"release_plan"`
	Recommendation repair.Guidance    `json:"recommendation"`
	Impact         impact.Report      `json:"impact"`
	Reason         string             `json:"reason,omitempty"`
	Key            string             `json:"key"`
	Finding        string             `json:"finding"`
	Related        []string           `json:"related,omitempty"`
	State          string             `json:"state"`
	Release        string             `json:"release_notes"`
	Runtime        string             `json:"runtime,omitempty"`
	TypeScript     bool               `json:"typescript,omitempty"`
	Result         *worker.Result     `json:"validation,omitempty"`
}

type localRunner func(context.Context, string, worker.Job) (worker.Result, error)

func local(ctx context.Context, fs *flag.FlagSet, args []string, out io.Writer, run localRunner) error {
	root := fs.String("root", ".", "root of a clean checkout")
	policy := fs.String("config", "", "path to repository YAML (defaults to all files)")
	goals := fs.String("goals", "", "approved patch goals outside the checkout")
	recipes := fs.String("recipes", "", "trusted JSON recipe bundle outside the checkout")
	registryFile := fs.String("registry", "", "signed algorithm registry outside the checkout")
	registryKey := fs.String("registry-key", "", "trusted Ed25519 public key in standard base64")
	registryDigest := fs.String("registry-digest", "", "optional SHA-256 hex pin for the signed registry message")
	catalog := fs.String("catalog", "", "trusted OSV JSON array")
	online := fs.Bool("osv", false, "query api.osv.dev for supported Go and npm crypto packages")
	npmCatalog := fs.String("npm-catalog", "", "trusted JSON array of pinned npm release metadata")
	format := fs.String("format", "json", "json, impact (Markdown), cbom or sarif (scan only)")
	image := fs.String("image", standardImage, "preloaded digest-pinned Go image (validate only)")
	jsImage := fs.String("js-image", "", "preloaded digest-pinned JavaScript and TypeScript image (validate only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	validate := fs.Name() == "validate"
	if fs.NArg() != 0 || *online && *catalog != "" || *format != "json" && *format != "impact" && (*format != "cbom" && *format != "sarif" || validate) {
		return errors.New("invalid arguments, use -help")
	}
	// Treat explicitly empty flags as configuration errors. A missing CI
	// variable must never silently turn off verification or a digest pin.
	var configured, pinned bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "registry", "registry-key":
			configured = true
		case "registry-digest":
			configured, pinned = true, true
		}
	})
	var reg *registry.Registry
	if configured {
		if *registryFile == "" || *registryKey == "" {
			return errors.New("supply both -registry and -registry-key")
		}
		var err error
		reg, err = registry.Load(*registryFile, *registryKey, time.Now())
		if err != nil {
			return err
		}
		if pinned && !strings.EqualFold(reg.Digest, *registryDigest) {
			return errors.New("registry does not match -registry-digest")
		}
	}
	c := config.Defaults()
	if *policy != "" {
		b, err := os.ReadFile(*policy)
		if err != nil {
			return err
		}
		c, err = config.Parse(b)
		if err != nil {
			return err
		}
		if validate && c.Validation.Profile != "auto" && c.Validation.Profile != worker.Profile && c.Validation.Profile != worker.JSProfile && c.Validation.Profile != worker.PythonProfile {
			return errors.New("validation profile unavailable")
		}
	}
	opts := inventory.Options{Include: c.Includes}
	if *npmCatalog != "" {
		b, err := os.ReadFile(*npmCatalog)
		if err != nil {
			return err
		}
		opts.NPMCatalog = b
	}
	if *online {
		opts.OSVURL = "https://api.osv.dev"
	}
	if *catalog != "" {
		b, err := os.ReadFile(*catalog)
		if err != nil {
			return err
		}
		opts.Catalog = b
	}
	var bundle []repair.Recipe
	if *recipes != "" {
		b, err := os.ReadFile(*recipes)
		if err != nil {
			return err
		}
		bundle, err = repair.Load(b)
		if err != nil {
			return err
		}
	}
	report, err := inventory.Scan(ctx, *root, opts)
	if err != nil {
		return err
	}
	if reg != nil {
		if !time.Now().Before(reg.Expires) {
			return errors.New("registry expired during scan")
		}
		if err := report.ApplyRegistry(reg, time.Now().UTC(), c.MaxReplacementBytes); err != nil {
			return err
		}
	}
	if *format == "cbom" || *format == "sarif" {
		encode := inventory.CBOM
		if *format == "sarif" {
			encode = inventory.SARIF
		}
		data, err := encode(report)
		if err != nil {
			return err
		}
		_, err = out.Write(append(data, '\n'))
		return err
	}
	candidates, err := repair.Plan(*root, c, &report, bundle)
	if err != nil {
		return err
	}
	if *goals != "" {
		b, e := os.ReadFile(*goals)
		if e != nil {
			return e
		}
		spec, e := repair.LoadGoals(b)
		if e != nil {
			return e
		}
		candidates, e = repair.Generate(*root, c, &report, candidates, spec)
		if e != nil {
			return e
		}
	}
	plans := []proposal{}
	failed := false
	for _, p := range candidates {
		item := proposal{Key: p.Key(), Finding: p.Finding.ID, Release: p.Notes(), State: "planned", Runtime: p.Runtime, TypeScript: p.TypeScript}
		releaseFiles := p.Files
		item.Impact = p.Impact
		item.Recommendation = repair.Recommend(p, report, "", "")
		for _, f := range p.Related {
			item.Related = append(item.Related, f.ID)
		}
		switch {
		case p.Private:
			item.State = "private_validation_required"
		case p.Ignored(c, nil, time.Now()):
			item.State = "suppressed"
		case p.SourcePatch():
			failed = failed || validate
			item.State = "needs-review"
			item.Reason = "Source generation requires the controller and a local model. No patch was produced."
		case validate:
			// The local identifier cannot authorize any GitHub mutation.
			selectedImage := *image
			if p.Runtime != "" {
				selectedImage = *jsImage
			}
			job := p.Job(1, repair.Digest(report)[:40], selectedImage, c)
			if job.Image == "" || c.Validation.Profile != "auto" && c.Validation.Profile != job.Profile() {
				failed = true
				item.State = "blocked"
				item.Result = &worker.Result{Profile: job.Profile(), Runtime: job.Runtime, Summary: "Supply the matching validation profile and digest-pinned worker image. JavaScript and TypeScript require -js-image."}
				break
			}
			result, err := run(ctx, *root, job)
			if err == nil && job.Module != "" {
				if err = inventory.CheckTarget(ctx, opts, job.Module, job.Version); err != nil {
					result.Passed = false
					result.Summary = "Target advisory check failed"
				}
			}
			if err != nil || !p.Verified(job, result) {
				result.Passed = false
				failed = true
				item.State = "blocked"
			} else if p.Finding.Scope == "core-library" {
				item.State = "needs-review"
				item.Reason = "Functional checks passed. Core-library changes require independent verification of the patch and cryptographic checks, which local validation cannot attest."
			} else if reason := p.Hold(result); reason != "" {
				item.State = "needs-review"
				item.Reason = reason
			} else if p.Signature != nil && p.Signature.RequireModel || p.Goal != nil && p.Goal.RequireModel {
				item.State = "needs-review"
				item.Reason = "The required model proposal is only available in the controller."
			} else {
				item.State = "validated"
			}
			if result.Passed {
				releaseFiles = result.Files
			}
			result.Files = nil
			item.Result = &result
		}
		item.ReleasePlan = p.Release("", releaseFiles, item.Result, item.State == "validated", item.Reason)
		item.Release = item.ReleasePlan.Markdown()
		plans = append(plans, item)
	}
	if validate && reg != nil {
		// A long validation job may outlive the registry that authorized planning.
		current, err := registry.Load(*registryFile, *registryKey, time.Now())
		if err != nil || current.Digest != reg.Digest {
			return errors.New("registry changed or expired during validation")
		}
	}
	if *format == "impact" {
		for i, plan := range plans {
			if _, err := fmt.Fprintf(out, "### %s · %s\n\n%s\n%s\n\n", plan.Key, plan.State, candidates[i].ImpactMarkdown(plan.Result), plan.Reason); err != nil {
				return err
			}
		}
	} else {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		if err := enc.Encode(struct {
			Report inventory.Report `json:"inventory"`
			Plans  []proposal       `json:"repairs"`
		}{report, plans}); err != nil {
			return err
		}
	}
	if failed {
		return errors.New("one or more repairs failed validation")
	}
	if validate && len(plans) == 0 {
		return errors.New("no applicable repair")
	}
	return nil
}

func openDB(path string) (*bolt.DB, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	if err := vault.Configure(db, os.Getenv("CIPHERMEND_STATE_KEY")); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}
func reconcile(fs *flag.FlagSet, args []string) error {
	path := fs.String("db", "controller.db", "existing state database, server stopped")
	id := fs.Int64("repo", 0, "numeric repository ID")
	op := fs.String("operation", "", "model operation ID")
	version := fs.Int64("version", 1, "monotonically increasing receipt version")
	cost := fs.Int64("nanos", -1, "total confirmed nanodollars charged")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id <= 0 || *op == "" || *version <= 0 || *cost < 0 || fs.NArg() != 0 {
		return errors.New("invalid receipt")
	}
	if _, err := os.Stat(*path); err != nil {
		return err
	}
	db, err := openDB(*path)
	if err != nil {
		return err
	}
	defer db.Close()
	defer vault.Forget(db)
	return (model.Ledger{DB: db}).Settle(*id, *op, *version, *cost, "")
}
func serve(ctx context.Context, fs *flag.FlagSet, args []string) error {
	path := fs.String("db", "controller.db", "private durable database file")
	addr := fs.String("listen", "127.0.0.1:8080", "listen behind an HTTPS proxy")
	settings := fs.String("settings", "", "operator settings JSON file")
	key := fs.String("key-file", "", "GitHub App PEM file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *settings == "" || *key == "" || fs.NArg() != 0 {
		return errors.New("expected -settings and -key-file")
	}
	file, err := os.Open(*settings)
	if err != nil {
		return err
	}
	defer file.Close()
	var c controller.Settings
	d := json.NewDecoder(file)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF || len(c.Grants) == 0 {
		return errors.New("invalid settings or no repository grants")
	}
	pem, err := os.ReadFile(*key)
	if err != nil {
		return err
	}
	client, err := forge.New(c.AppID, pem, "")
	if err != nil {
		return err
	}
	db, err := openDB(*path)
	if err != nil {
		return err
	}
	defer db.Close()
	defer vault.Forget(db)
	s := controller.Service{C: c, DB: db, Secret: []byte(os.Getenv("CIPHERMEND_WEBHOOK_SECRET"))}
	if err := s.Init(client); err != nil {
		return err
	}
	api := http.Server{Addr: *addr, Handler: s.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 90 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32 << 10}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	defer listener.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stopped := make(chan struct{})
	go func() {
		<-ctx.Done()
		drain, end := context.WithTimeout(context.Background(), 15*time.Second)
		defer end()
		if api.Shutdown(drain) != nil {
			_ = api.Close()
		}
		close(stopped)
	}()
	done := make(chan struct{})
	go func() { defer close(done); s.Start(ctx) }()
	slog.Info("starting controller", "listen", *addr, "repositories", len(c.Grants))
	err = api.Serve(listener)
	cancel()
	<-stopped
	<-done
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
