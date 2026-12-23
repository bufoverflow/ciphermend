package repair

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

// DiscoverDigestGoals proposes Uint8Array view semantics for standalone Node
// helpers. It requires an inventory of the same immutable snapshot. The AST
// check and subsequent Generate pass pin the export, algorithm, encoding and
// file hash. No source or repository instructions become model input.
func DiscoverDigestGoals(root string, c config.Config, report *inventory.Report, requireModel bool) ([]Goal, error) {
	if report == nil {
		return nil, invalidGoal
	}
	if c.Validation.JavaScript != "node" || (c.Validation.Profile != "auto" && c.Validation.Profile != worker.JSProfile) {
		return nil, nil
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()

	// Consider only modules with a single inventoried operation. Multiple
	// calls or an ambiguous consumer require a reviewed contract.
	sites := make(map[string]*inventory.Use)
	for i := range report.Uses {
		u := &report.Uses[i]
		if len(u.Path) > 512 || path.Ext(u.Path) != ".mjs" || !worker.ValidJSSourcePath(u.Path) {
			continue
		}
		if _, seen := sites[u.Path]; seen {
			sites[u.Path] = nil
		} else {
			sites[u.Path] = u
		}
	}

	now := time.Now()
	var goals []Goal
	for _, name := range slices.Sorted(maps.Keys(sites)) {
		u := sites[name]
		if u == nil || u.Language != "JavaScript" || u.Provider != "node:crypto" || u.API != "createHash" ||
			!identifier.MatchString(u.Consumer) || !c.Includes(name) || requiresBinding(report, name) ||
			c.Ignored(digestID(name), "digest-contract", now) || c.UpdateIgnored(name, u.Algorithm, "digest-contract") {
			continue
		}
		test := digestTestPath(name)
		if !worker.ValidJSTestPath(test) || !c.Includes(test) || !regularParents(dir, name) {
			continue
		}
		if _, err := dir.Lstat(test); !errors.Is(err, os.ErrNotExist) {
			continue
		}
		g, ok := discoverDigest(dir, *u, requireModel)
		if !ok {
			continue
		}
		if len(goals) == maxGoals {
			report.Gaps = append(report.Gaps, "Digest discovery reached the per-review goal limit. Additional modules were skipped.")
			break
		}
		goals = append(goals, g)
	}
	return goals, nil
}

// os.Root limits access to the snapshot but an internal symlink could still
// alias an excluded directory. Check every component before opening the file.
func regularParents(dir *os.Root, name string) bool {
	for i := range name {
		if name[i] == '/' {
			if info, err := dir.Lstat(name[:i]); err != nil || !info.IsDir() {
				return false
			}
		}
	}
	return true
}

func discoverDigest(dir *os.Root, u inventory.Use, requireModel bool) (Goal, bool) {
	switch u.Algorithm {
	case "SHA-256", "SHA-384", "SHA-512":
	default:
		return Goal{}, false
	}
	data, ok := boundedSource(dir, u.Path, maxDigestBytes)
	if !ok {
		return Goal{}, false
	}
	g := Goal{Kind: "digest-patch", Path: u.Path, SHA: Hash(data), Export: u.Consumer,
		Algorithm: "sha" + strings.TrimPrefix(u.Algorithm, "SHA-"), RequireModel: requireModel}
	// The inventory omits encoding. Only the exact return expression can
	// establish a match, even when comments mention another representation.
	for _, encoding := range []string{"hex", "base64", "base64url"} {
		g.Encoding = encoding
		if bytes.Contains(data, []byte(encoding)) && g.valid() && locateDigest(data, g) != nil {
			return g, true
		}
	}
	return Goal{}, false
}
