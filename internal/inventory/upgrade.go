package inventory

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path"

	"golang.org/x/mod/modfile"
)

// Upgrade is a pure proposal for an immutable checkout. The caller must resolve
// the candidate graph, collect verified sums and validate in isolation. It must
// refresh advisory evidence before publishing or promoting a change.
func Upgrade(root string, f Finding) (map[string][]byte, error) {
	if f.verified != f.binding() || !f.Substantiated || f.Fixed == "" {
		return nil, errors.New("a fresh, supported advisory upgrade is required")
	}
	if f.RuleID == "osv-npm-crypto" {
		return upgradeNPM(root, f)
	}
	if f.RuleID != "osv-go-crypto" || !supported(f.Package) ||
		!compatible(f.Package, f.Current, f.Fixed) || path.Base(f.Path) != "go.mod" || !fs.ValidPath(f.Path) {
		return nil, errors.New("a fresh, supported advisory upgrade is required")
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	if unsupportedLayout(dir, path.Dir(f.Path)) {
		return nil, errors.New("workspace or vendoring requires separate resolution")
	}
	data, err := readFile(dir, f.Path)
	if err != nil || digest(data) != f.ManifestSHA256 {
		return nil, errors.New("stale or unreadable module manifest")
	}
	m, err := modfile.Parse(f.Path, data, nil)
	if err != nil {
		return nil, errors.New("invalid module manifest")
	}
	for _, req := range m.Require {
		if req.Mod.Path != f.Package || req.Indirect || req.Mod.Version != f.Current {
			continue
		}
		start, end := req.Syntax.Span()
		// Preserve every other byte, including comments and nonstandard layout.
		if !bytes.HasSuffix(data[start.Byte:end.Byte], []byte(f.Current)) {
			break
		}
		candidate := bytes.Clone(data[:end.Byte-len(f.Current)])
		candidate = append(candidate, f.Fixed...)
		candidate = append(candidate, data[end.Byte:]...)
		if _, err := modfile.Parse(f.Path, candidate, nil); err != nil {
			break
		}
		return map[string][]byte{f.Path: candidate}, nil
	}
	return nil, errors.New("unsupported direct requirement")
}
