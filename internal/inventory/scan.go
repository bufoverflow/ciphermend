// Package inventory records source observations and evaluates published package
// advisories. It never runs repository code or stores source snippets. Scan
// expects an immutable checkout. A caller may supply a trusted resolver and
// either a trusted advisory catalog or an OSV service, independently.
package inventory

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"time"
)

type Options struct {
	Cache   *SourceCache
	Full    bool
	Include func(path string) bool
	// GoList provides the output of go list -m -json all in a sandbox at
	// the given checkout-relative module directory. Nil means manifest only.
	GoList     func(ctx context.Context, dir string) ([]byte, error)
	OSVURL     string // Service root such as https://api.osv.dev. Empty disables HTTP.
	Client     *http.Client
	Catalog    []byte // Operator-provided JSON array of OSV records, never repository data.
	NPMCatalog []byte // Trusted array of exact npm registry version documents.
	// PreviousIDs refreshes earlier source IDs even after they vanish from a batch.
	PreviousIDs []string
}

type RegistryRef struct {
	Generation uint64    `json:"generation"`
	Digest     string    `json:"digest"`
	Expires    time.Time `json:"expires"`
}
type Report struct {
	Decisions         []Decision     `json:"decisions,omitempty"`
	Registry          *RegistryRef   `json:"registry,omitempty"`
	Uses              []Use          `json:"uses"`
	Dependencies      []Dependency   `json:"dependencies"`
	Findings          []Finding      `json:"findings"`
	Gaps              []string       `json:"gaps"`
	Coverage          Coverage       `json:"coverage"`
	Withdrawn         []string       `json:"withdrawn,omitempty"`
	Contexts          []ContextChunk `json:"contexts,omitempty"`
	ContextsTruncated bool           `json:"contexts_truncated,omitempty"`
	graph             *callIndex
}

type Coverage struct {
	Attempted   int `json:"attempted"`
	Completed   int `json:"completed"`
	Failed      int `json:"failed"`
	Excluded    int `json:"excluded"`
	Unsupported int `json:"unsupported"`
	// Count runtime TS sources even when parsing fails. Repairs still require
	// TypeScript checks for these repositories.
	TypeScript int `json:"typescript,omitempty"`
	// Also count runtime Python even when parsing fails, excluding stubs.
	Python int `json:"python,omitempty"`
}

type Use struct {
	ID        string `json:"id,omitempty"`
	Path      string `json:"path"`
	Line      int    `json:"line"`
	Column    int    `json:"column"`
	Language  string `json:"language"`
	Provider  string `json:"provider"`
	API       string `json:"api"`
	Algorithm string `json:"algorithm,omitempty"`
	Purpose   string `json:"purpose"`
	Consumer  string `json:"consumer"`
	Evidence  string `json:"evidence"`
}

type Dependency struct {
	Path           string `json:"path"`
	Location       string `json:"location,omitempty"`
	Ecosystem      string `json:"ecosystem"`
	Name           string `json:"name"`
	Version        string `json:"version"`
	Requirement    string `json:"requirement,omitempty"`
	Resolved       bool   `json:"resolved"`
	Direct         bool   `json:"direct"`
	Replaced       bool   `json:"replaced,omitempty"`
	manifestSHA256 string
	editable       bool
	npm            *npmState
}

type Finding struct {
	ID             string   `json:"id"`
	RuleID         string   `json:"rule_id"`
	Scope          string   `json:"scope"`
	Mechanism      string   `json:"mechanism"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Evidence       string   `json:"evidence"`
	Path           string   `json:"path"`
	Package        string   `json:"package"`
	Current        string   `json:"current"`
	Fixed          string   `json:"fixed,omitempty"`
	Substantiated  bool     `json:"substantiated"`
	Resolved       bool     `json:"resolved"`
	Advisory       string   `json:"advisory"`
	Aliases        []string `json:"aliases"`
	Sources        []Source `json:"sources"`
	ManifestSHA256 string   `json:"manifest_sha256"`
	LockSHA256     string   `json:"lock_sha256,omitempty"`
	RegistrySHA256 string   `json:"registry_sha256,omitempty"`
	npm            *npmUpgrade
	// Binds a freshly verified result to the recipe. Deserializing a report
	// cannot turn untrusted input into permission to propose an upgrade.
	verified [32]byte
}

type Source struct {
	ID       string `json:"id"`
	Modified string `json:"modified,omitempty"`
	SHA256   string `json:"sha256"`
}

const (
	maxFile    = 4 << 20
	maxEntries = 20000
	maxBytes   = 64 << 20
)

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func readFile(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFile {
		return nil, errors.New("unreadable, special, or oversized file")
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(data) > maxFile {
		return nil, errors.New("read failed or exceeded file limit")
	}
	return data, nil
}

// Scan keeps local coverage information when an advisory lookup fails. The
// returned error means that no advisory conclusion can be drawn from the scan.
func Scan(ctx context.Context, root string, opts Options) (Report, error) {
	r := Report{Uses: []Use{}, Dependencies: []Dependency{}, Findings: []Finding{},
		Gaps: []string{"Static inventory only. Runtime reachability, deployment, and key lifecycle are unknown."}}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return r, err
	}
	defer dir.Close()
	r.graph = newCallIndex()
	cache := opts.Cache.begin(opts.Full)
	defer cache.close()
	count, size := 0, 0
	// WalkDir visits package-lock.json before package.json in the same directory.
	locked := make(map[string]bool)
	err = fs.WalkDir(dir.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			return walkErr
		}
		count++
		if count > maxEntries || size >= maxBytes || len(r.Uses)+len(r.Dependencies) >= maxEntries {
			return fs.SkipAll
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git":
				return fs.SkipDir
			case "node_modules", ".venv", "vendor":
				r.Gaps = append(r.Gaps, name+": installed or vendored files omitted")
				r.Coverage.Excluded++
				return fs.SkipDir
			}
			return nil
		}
		if !entry.Type().IsRegular() || (opts.Include != nil && !opts.Include(name)) {
			r.Coverage.Excluded++
			r.Gaps = append(r.Gaps, name+": excluded by scope or nonregular file")
			return nil
		}
		kind := strings.ToLower(path.Ext(name))
		switch entry.Name() {
		case "go.mod", "package.json", "package-lock.json", "requirements.txt", "requirements.in", "pyproject.toml", "poetry.lock", "uv.lock", "pylock.toml", "Pipfile", "Pipfile.lock", "Cargo.lock", "pom.xml", "packages.lock.json", "Gemfile.lock", "composer.lock":
			kind = entry.Name()
		default:
			base := entry.Name()
			if (strings.HasPrefix(base, "requirements-") || strings.HasPrefix(base, "requirements_") || path.Base(path.Dir(name)) == "requirements") && (kind == ".txt" || kind == ".in") {
				kind = "requirements.txt"
			}
			switch kind {
			case "requirements.txt":
			case ".ts", ".tsx", ".mts", ".cts":
				if strings.HasSuffix(strings.ToLower(name), ".d"+kind) {
					r.Coverage.Excluded++
					r.Gaps = append(r.Gaps, "TypeScript declaration files excluded from runtime inventory.")
					return nil
				}
				r.Coverage.TypeScript++
			case ".py", ".pyw":
				r.Coverage.Python++
			case ".pyi":
				r.Coverage.Excluded++
				r.Gaps = append(r.Gaps, "Python declaration stubs excluded from runtime inventory.")
				return nil
			case ".go", ".js", ".cjs", ".mjs", ".jsx", ".html", ".htm", ".c", ".h", ".cpp", ".cc", ".hpp":
			default:
				if portableSuffix(kind) {
					break
				}
				r.Coverage.Unsupported++
				switch kind {
				case ".s", ".asm", ".so", ".a", ".dll", ".dylib", ".node":
					r.Gaps = append(r.Gaps, name+": native or assembly analysis unsupported")
				}
				return nil
			}
		}
		r.Coverage.Attempted++
		data, err := readFile(dir, name)
		size += len(data)
		if err == nil {
			switch kind {
			case "go.mod":
				err = r.goModule(ctx, dir, name, data, opts)
			case "package-lock.json":
				err = r.npmLock(dir, name, data, opts)
				locked[path.Dir(name)] = err == nil
			case "package.json":
				err = r.npmManifest(name, data, locked[path.Dir(name)])
			case "requirements.txt", "requirements.in", "pyproject.toml", "poetry.lock", "uv.lock", "pylock.toml", "Pipfile", "Pipfile.lock":
				err = r.pythonManifest(name, kind, data)
			case "Cargo.lock", "pom.xml", "packages.lock.json", "Gemfile.lock", "composer.lock":
				err = r.extraManifest(name, kind, data)
			default:
				err = r.source(ctx, name, kind, data, &cache)
			}
		}
		if err != nil {
			r.Coverage.Failed++
			r.Gaps = append(r.Gaps, name+": file unreadable, oversized, or invalid for its adapter")
		} else {
			r.Coverage.Completed++
		}
		return nil
	})
	graph := r.graph
	r.graph = nil
	if err != nil {
		return r, err
	}
	if count > maxEntries || size >= maxBytes || len(r.Uses)+len(r.Dependencies) >= maxEntries {
		r.ContextsTruncated = true
		r.Gaps = append(r.Gaps, "Scan limit reached. Remaining files or observations may be omitted.")
	}
	if r.Coverage.Unsupported > 0 {
		r.Gaps = append(r.Gaps, fmt.Sprintf("%d files without a supported source or package format", r.Coverage.Unsupported))
	}
	if err = graph.finish(ctx, &r); err == nil {
		err = r.identify()
	}
	if err == nil {
		err = r.advisories(ctx, opts)
	}
	if err == nil {
		opts.Cache.commit(cache)
	}
	slices.Sort(r.Gaps)
	r.Gaps = slices.Compact(r.Gaps)
	return r, err
}
