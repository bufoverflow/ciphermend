package inventory

import (
	"context"
	"path"
	"strings"
)

// CheckTransition supplements an operator-reviewed recipe with a fresh parse.
// Accept a single observed algorithm replacement, keeping every other known
// algorithm count unchanged. This never establishes application compatibility.
func CheckTransition(name string, before, after []byte, d Decision) bool {
	if !d.Verified() || d.Path != name || d.State != "confirmed" || d.Action != "replace" || d.Algorithm == d.Replacement || d.Replacement == "" {
		return false
	}
	ext := strings.ToLower(path.Ext(name))
	switch ext {
	case ".go", ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts":
	default:
		return false
	}
	delta := map[string]int{}
	found := false
	for i, src := range [][]byte{before, after} {
		r := Report{graph: newCallIndex()}
		if r.source(context.Background(), name, ext, src, &scanCache{}) != nil || len(r.Uses) >= maxEntries || r.identify() != nil {
			return false
		}
		for _, u := range r.Uses {
			u.Algorithm = strings.ToUpper(u.Algorithm)
			if i == 0 {
				if u.ID == d.Occurrence && u.Algorithm == d.Algorithm {
					found = true
				}
				delta[u.Algorithm]--
			} else {
				delta[u.Algorithm]++
			}
		}
	}
	if !found || delta[d.Algorithm] != -1 || delta[d.Replacement] != 1 {
		return false
	}
	for alg, n := range delta {
		if alg != d.Algorithm && alg != d.Replacement && n != 0 {
			return false
		}
	}
	return true
}
