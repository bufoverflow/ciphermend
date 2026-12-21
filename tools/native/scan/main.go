// The scanner runs with read access only and never executes the target.
package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/registry"
	"github.com/bufoverflow/ciphermend/tools/native"
)

var invalid = errors.New("invalid inventory inputs")

func collect(ctx context.Context, path string) (native.Summary, string, error) {
	s := native.Summary{Run: native.Current(), OSV: os.Getenv("CHECK_OSV") == "true"}
	root, err := os.OpenRoot(path)
	if err != nil {
		return s, "", err
	}
	defer root.Close()
	// Reject symlinks at both levels, even when the destination is inside
	// the checkout. No caller input selects a host file or remote endpoint.
	dir, err := root.Lstat(".github")
	if err != nil || !dir.IsDir() {
		return s, "", invalid
	}
	info, err := root.Lstat(config.Path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > config.MaxSize {
		return s, "", invalid
	}
	data, err := root.ReadFile(config.Path)
	if err != nil {
		return s, "", err
	}
	cfg, err := config.Parse(data)
	if err != nil {
		return s, "", err
	}
	var reg *registry.Registry
	if os.Getenv("CHECK_REGISTRY") == "true" {
		reg, err = registry.Load(path+"/.github/ciphermend-registry.json", os.Getenv("REGISTRY_KEY"), time.Now())
		if err != nil || reg.Digest != os.Getenv("REGISTRY_DIGEST") {
			return s, "", invalid
		}
		s.Registry, s.Expires = reg.Digest, reg.Expires
	}
	// Advisory metadata must not become a use of the algorithm it describes.
	opts := inventory.Options{Include: func(name string) bool {
		return name != ".github/ciphermend-registry.json" && cfg.Includes(name)
	}}
	if s.OSV {
		opts.OSVURL = "https://api.osv.dev"
	}
	report, err := inventory.Scan(ctx, path, opts)
	if err != nil {
		return s, "", err
	}
	if err := report.ApplyRegistry(reg, time.Now().UTC(), cfg.MaxReplacementBytes); err != nil {
		return s, "", err
	}
	c := report.Coverage
	s.Completed, s.Failed, s.Unsupported, s.Excluded = c.Completed, c.Failed, c.Unsupported, c.Excluded
	s.Uses, s.Dependencies = len(report.Uses), len(report.Dependencies)
	s.Partial = c.Failed > 0 || report.ContextsTruncated || c.Completed == 0
	raw, err := inventory.SARIF(report)
	if err != nil {
		return s, "", err
	}
	var doc struct {
		Runs []struct{ Results []json.RawMessage }
	}
	if json.Unmarshal(raw, &doc) != nil || len(doc.Runs) != 1 {
		return s, "", invalid
	}
	s.Alerts = len(doc.Runs[0].Results)
	if os.Getenv("UPLOAD_ALERTS") != "true" || s.Partial || (!s.OSV && reg == nil) {
		return s, "", nil
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if _, err := z.Write(raw); err != nil {
		return s, "", err
	}
	if err := z.Close(); err != nil {
		return s, "", err
	}
	// Cap the transport below the per-environment-variable size limit.
	payload := base64.StdEncoding.EncodeToString(buf.Bytes())
	if len(payload) > 96<<10 {
		return s, "", nil
	}
	s.AlertsDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
	return s, payload, nil
}

func main() {
	s, alerts, err := collect(context.Background(), "target")
	if err == nil && s.Valid(time.Now()) {
		data, _ := json.Marshal(s)
		out, err := os.OpenFile(os.Getenv("GITHUB_OUTPUT"), os.O_APPEND|os.O_WRONLY, 0)
		if err == nil {
			_, err = fmt.Fprintf(out, "summary=%s\nalerts=%s\n", data, alerts)
			if closeErr := out.Close(); err == nil && closeErr == nil {
				return
			}
		}
	}
	// Scanner errors can contain target-controlled paths or YAML.
	fmt.Fprintln(os.Stderr, "Inventory failed. Check repository configuration, registry pins, coverage and feed availability.")
	os.Exit(1)
}
