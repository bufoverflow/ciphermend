package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
)

// doctor performs local checks only. It never reads provider keys, contacts
// GitHub, uploads findings or authorizes a write.
func doctor(ctx context.Context, fs *flag.FlagSet, args []string, out io.Writer) error {
	root := fs.String("root", ".", "checkout to inspect")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected doctor arguments")
	}
	dir, err := os.OpenRoot(*root)
	if err != nil {
		return err
	}
	defer dir.Close()
	for _, part := range []string{".github", config.Path} {
		info, err := dir.Lstat(part)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || part == config.Path && (!info.Mode().IsRegular() || info.Size() > config.MaxSize) {
			return errors.New("expected a regular .github/ciphermend.yml within the checkout")
		}
	}
	b, err := dir.ReadFile(config.Path)
	if err != nil {
		return err
	}
	cfg, err := config.Parse(b)
	if err != nil {
		return errors.New("invalid .github/ciphermend.yml")
	}
	inv, err := inventory.Scan(ctx, *root, inventory.Options{Include: cfg.Includes})
	if err != nil {
		return errors.New("local inventory failed")
	}
	checks := map[string]any{"configuration": "valid", "execution": cfg.Execution.Backend, "monthly_model_usd": cfg.Budget.Monthly, "coverage": inv.Coverage, "occurrences": len(inv.Uses), "dependencies": len(inv.Dependencies), "github_permissions": "unchecked", "worker_identity": "unchecked", "provider_credentials": "unchecked", "writes_enabled": false}
	var blockers []string
	if inv.Coverage.Failed > 0 || inv.Coverage.Completed == 0 || inv.ContextsTruncated {
		blockers = append(blockers, "incomplete inventory")
	}
	if amount, _ := cfg.Budget.Monthly.Nanos(); cfg.Model.Profile != "offline" && amount == 0 {
		blockers = append(blockers, "model profile has zero budget")
	}
	checks["local_blockers"] = blockers
	if err := json.NewEncoder(out).Encode(checks); err != nil {
		return err
	}
	if len(blockers) != 0 {
		return errors.New(strings.Join(blockers, ", "))
	}
	return nil
}
