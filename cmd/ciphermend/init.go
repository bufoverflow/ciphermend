package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/config"
)

const reviewPolicy = `version: 1
updates:
  - directory: "/"
    schedule:
      interval: %s
    open-pull-requests-limit: 5
execution:
  backend: hosted
model:
  profile: %s
budget:
  monthly_usd: '%s'
validation:
  profile: auto
  javascript: node
`

const reviewCaller = `name: Ciphermend PRs
on:
  workflow_dispatch:
    inputs:
      initialize:
        description: Create the encrypted checkpoint on first installation only
        type: boolean
        default: false
  schedule:
    - cron: '%s'

permissions: {}
jobs:
  review:
    if: github.ref == format('refs/heads/{0}', github.event.repository.default_branch)
    permissions:
      contents: write
      pull-requests: write
      checks: write
    uses: bufoverflow/ciphermend/.github/workflows/review.yml@%s
    with:
      provider: '%s'
      monthly-usd: '%s'
      initialize: ${{ github.event_name == 'workflow_dispatch' && inputs.initialize }}
      osv: %t
    secrets:
      CIPHERMEND_REVIEW_KEY: ${{ secrets.CIPHERMEND_REVIEW_KEY }}
`

func initReview(fs *flag.FlagSet, args []string, out io.Writer) error {
	root := fs.String("root", ".", "repository checkout")
	ref := fs.String("ref", "", "reviewed Ciphermend commit (40 lowercase hexadecimal characters)")
	provider := fs.String("provider", "offline", "offline, runner-qwen, openai or anthropic")
	monthly := fs.String("monthly-usd", "0.00", "monthly model ceiling in USD, e.g. 1.00")
	interval := fs.String("interval", "weekly", "daily, weekly or monthly")
	osv := fs.Bool("osv", false, "query OSV for supported public dependency coordinates")
	existing := fs.Bool("existing", false, "reuse a matching .github/ciphermend.yml unchanged")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || !regexp.MustCompile("^[a-f0-9]{40}$").MatchString(*ref) || *ref == strings.Repeat("0", 40) {
		return errors.New("supply -ref with the full lowercase SHA of a reviewed Ciphermend commit")
	}
	if *interval != "weekly" && *interval != "daily" && *interval != "monthly" {
		return errors.New("expected -interval daily, weekly or monthly")
	}
	var secret string
	switch *provider {
	case "offline":
	case "runner-qwen":
		if *osv {
			return errors.New("runner-qwen does not support -osv")
		}
	case "openai", "anthropic":
		secret = strings.ToUpper(*provider) + "_API_KEY"
	default:
		return errors.New("expected -provider offline, runner-qwen, openai or anthropic")
	}
	amount, err := config.Money(*monthly).Nanos()
	if err != nil || (amount == 0) != (*provider == "offline") {
		return errors.New("supply a positive -monthly-usd with two decimal places for a model, or 0.00 for offline")
	}

	// Only validated flags enter YAML. Derive the schedule from the policy
	// parser, never from interpolated repository content.
	policy := fmt.Sprintf(reviewPolicy, *interval, *provider, *monthly)
	cfg, err := config.Parse([]byte(policy))
	if err != nil {
		return err
	}
	caller := fmt.Sprintf(reviewCaller, cfg.Reviews.Deep.Cron, *ref, *provider, *monthly, *osv)
	if secret != "" {
		caller += fmt.Sprintf("      %s: ${{ secrets.%s }}\n", secret, secret)
	}
	if err := installReview(*root, *existing, cfg, policy, caller); err != nil {
		return err
	}
	var modelSetup string
	if secret != "" {
		modelSetup = "Confirm standard token-only rates and limits before enabling paid calls.\n  gh secret set " + secret + "\n"
	}
	_, err = fmt.Fprintf(out, `Review .github/ciphermend.yml and .github/workflows/ciphermend-prs.yml.
In the target repository, enable "Allow GitHub Actions to create and approve pull requests".
Check existing secrets from the checkout root with gh secret list.
Only on a fresh installation, create the checkpoint key. Never replace an existing key.
  openssl rand -base64 32 | gh secret set CIPHERMEND_REVIEW_KEY
%sCommit the files and merge them into the default branch.
Run once on that branch to initialize a fresh installation.
  gh workflow run ciphermend-prs.yml -f initialize=true
For later runs omit -f initialize=true.
`, modelSetup)
	return err
}

// Hold open directory handles and create files exclusively. If the second
// write fails, roll back only files and directories we created.
func installReview(root string, existing bool, cfg config.Config, policy, caller string) (err error) {
	if root == "" || strings.Contains("/"+filepath.ToSlash(root)+"/", "/../") {
		return errors.New("expected a checkout path without traversal")
	}
	root = filepath.Clean(root)
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return errors.New("expected a real repository directory")
	}
	repo, err := os.OpenRoot(root)
	if err != nil {
		return err
	}
	defer repo.Close()
	if opened, e := repo.Stat("."); e != nil || !os.SameFile(info, opened) {
		return errors.New("checkout changed during initialization")
	}

	rollback := func(dir *os.Root, name string, made os.FileInfo) {
		if err == nil {
			return
		}
		if now, e := dir.Lstat(name); e == nil && os.SameFile(made, now) {
			err = errors.Join(err, dir.Remove(name))
		}
	}
	dir := repo
	for _, entry := range []struct {
		folder, name, data string
		reuse              bool
	}{
		{".github", filepath.Base(config.Path), policy, existing},
		{"workflows", "ciphermend-prs.yml", caller, false},
	} {
		mkdirErr := dir.Mkdir(entry.folder, 0755)
		if mkdirErr != nil && !errors.Is(mkdirErr, os.ErrExist) {
			return mkdirErr
		}
		info, e := dir.Lstat(entry.folder)
		if e != nil || !info.IsDir() {
			return errors.New("expected real .github and workflows directories")
		}
		if mkdirErr == nil {
			defer rollback(dir, entry.folder, info)
		}
		child, e := dir.OpenRoot(entry.folder)
		if e != nil {
			return e
		}
		defer child.Close()
		if opened, e := child.Stat("."); e != nil || !os.SameFile(info, opened) {
			return errors.New("checkout changed during initialization")
		}
		dir = child
		if entry.reuse {
			if e := matchReviewPolicy(dir, entry.name, cfg); e != nil {
				return e
			}
			continue
		}
		f, e := dir.OpenFile(entry.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if e != nil {
			return fmt.Errorf("cannot create %s without overwriting an existing file: %w", entry.name, e)
		}
		info, e = f.Stat()
		if e != nil {
			f.Close()
			return e
		}
		defer rollback(dir, entry.name, info)
		_, e = io.WriteString(f, entry.data)
		if e = errors.Join(e, f.Close()); e != nil {
			return e
		}
	}
	return nil
}

func matchReviewPolicy(dir *os.Root, name string, want config.Config) error {
	bad := errors.New("expected a regular .github/ciphermend.yml matching the schedule, provider, budget, hosted execution and Node validation")
	info, err := dir.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > config.MaxSize {
		return bad
	}
	f, err := dir.Open(name)
	if err != nil {
		return bad
	}
	defer f.Close()
	if opened, e := f.Stat(); e != nil || !os.SameFile(info, opened) {
		return bad
	}
	data, err := io.ReadAll(io.LimitReader(f, config.MaxSize+1))
	if err != nil {
		return bad
	}
	got, err := config.Parse(data)
	if err != nil || got.Execution != want.Execution || got.Model != want.Model || got.Budget != want.Budget ||
		got.Reviews.Deep != want.Reviews.Deep || got.Validation.Profile != want.Validation.Profile || got.Validation.JavaScript != want.Validation.JavaScript {
		return bad
	}
	return nil
}
