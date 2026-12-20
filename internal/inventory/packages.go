package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

func unsupportedLayout(root *os.Root, dir string) bool {
	// Vendored builds and workspace replacements can silently override go.mod.
	if _, err := root.Lstat(path.Join(dir, "vendor")); !errors.Is(err, fs.ErrNotExist) {
		return true
	}
	for {
		if _, err := root.Lstat(path.Join(dir, "go.work")); !errors.Is(err, fs.ErrNotExist) {
			return true
		}
		if dir == "." {
			return false
		}
		dir = path.Dir(dir)
	}
}

func (r *Report) goModule(ctx context.Context, root *os.Root, name string, data []byte, opts Options) error {
	m, err := modfile.Parse(name, data, nil)
	if err != nil || m.Module == nil {
		return errors.New("invalid module file")
	}
	if len(m.Require) > maxEntries {
		return errors.New("too many modules")
	}
	dir := path.Dir(name)
	editable := !unsupportedLayout(root, dir)
	if !editable {
		r.Gaps = append(r.Gaps, name+": workspace or vendoring requires separate resolution")
	}
	excluded := make(map[string]bool)
	for _, ex := range m.Exclude {
		excluded[ex.Mod.Path] = true
	}
	replaced := make(map[string]bool)
	for _, rep := range m.Replace {
		replaced[rep.Old.Path] = true
	}
	deps := make(map[string]Dependency)
	sum := digest(data)
	for _, req := range m.Require {
		pkg, v := req.Mod.Path, req.Mod.Version
		if _, dup := deps[pkg]; dup || module.Check(pkg, v) != nil {
			return errors.New("ambiguous or invalid requirement")
		}
		deps[pkg] = Dependency{Path: name, Ecosystem: "Go", Name: pkg, Version: v, Requirement: v,
			Direct: !req.Indirect, Replaced: replaced[pkg], manifestSHA256: sum, editable: editable && !excluded[pkg]}
	}
	if len(replaced) > 0 || len(excluded) > 0 {
		r.Gaps = append(r.Gaps, name+": modules with replace or exclude directives are ineligible for automatic upgrades")
	}
	resolved := false
	if opts.GoList != nil && editable {
		if raw, err := opts.GoList(ctx, dir); err == nil && len(raw) <= maxBytes {
			if graph, ok := resolveGraph(raw, m.Module.Mod.Path, name, deps); ok {
				deps, resolved = graph, true
			}
		}
	}
	if !resolved {
		r.Gaps = append(r.Gaps, name+": Go requirements are minimums. Selected module versions and transitive dependencies are unconfirmed.")
	}
	for _, p := range slices.Sorted(maps.Keys(deps)) {
		if len(r.Dependencies) >= maxEntries {
			break
		}
		r.Dependencies = append(r.Dependencies, deps[p])
	}
	return nil
}

// Accept only a complete, consistent output stream for the expected module.
// Never treat go.sum entries or declared minimums as resolution evidence.
func resolveGraph(raw []byte, main, name string, req map[string]Dependency) (map[string]Dependency, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	result := make(map[string]Dependency)
	mainSeen := false
	for {
		var m struct {
			Path, Version  string
			Main           bool
			Error, Replace json.RawMessage
		}
		err := dec.Decode(&m)
		if err == io.EOF {
			break
		}
		if err != nil || m.Error != nil || len(result) >= maxEntries {
			return nil, false
		}
		if m.Main {
			if m.Path != main || mainSeen {
				return nil, false
			}
			mainSeen = true
			continue
		}
		if _, dup := result[m.Path]; dup || m.Path == main || module.Check(m.Path, m.Version) != nil {
			return nil, false
		}
		d, ok := req[m.Path]
		if !ok {
			d = Dependency{Path: name, Ecosystem: "Go", Name: m.Path}
		} else if semver.Compare(m.Version, d.Requirement) < 0 {
			return nil, false
		}
		d.Replaced = d.Replaced || m.Replace != nil
		d.Version, d.Resolved = m.Version, !d.Replaced
		result[m.Path] = d
	}
	if !mainSeen {
		return nil, false
	}
	for pkg := range req {
		if _, ok := result[pkg]; !ok {
			return nil, false
		}
	}
	return result, true
}

var (
	npmName = regexp.MustCompile(`^(?:@[a-zA-Z0-9._-]+/)?[a-zA-Z0-9._-]+$`)
	pin     = regexp.MustCompile(`^([a-zA-Z0-9._-]+)\s*==\s*([0-9][a-zA-Z0-9.+_-]*)$`)
)

func (r *Report) npmLock(name string, data []byte) error {
	var lock struct {
		LockfileVersion int
		Packages        map[string]struct {
			Name, Version                                       string
			Link                                                bool
			Dependencies, DevDependencies, OptionalDependencies map[string]string
		}
	}
	if err := json.Unmarshal(data, &lock); err != nil || lock.Packages == nil || (lock.LockfileVersion != 2 && lock.LockfileVersion != 3) {
		return errors.New("need npm lockfile v2 or v3")
	}
	root := lock.Packages[""]
	for _, loc := range slices.Sorted(maps.Keys(lock.Packages)) {
		if len(r.Dependencies) >= maxEntries {
			break
		}
		if loc == "" {
			continue
		}
		p := lock.Packages[loc]
		pkg := p.Name
		index := strings.LastIndex(loc, "node_modules/")
		if pkg == "" && index >= 0 {
			pkg = loc[index+len("node_modules/"):]
		}
		if p.Link || !npmName.MatchString(pkg) || version(p.Version) == "" {
			r.Gaps = append(r.Gaps, name+": npm links, workspaces, or unsupported versions skipped")
			continue
		}
		direct := index == 0 && (root.Dependencies[pkg] != "" || root.DevDependencies[pkg] != "" || root.OptionalDependencies[pkg] != "")
		r.Dependencies = append(r.Dependencies, Dependency{Path: name, Ecosystem: "npm", Name: pkg, Version: p.Version, Direct: direct, Resolved: true})
	}
	return nil
}

func (r *Report) requirements(name string, data []byte) {
	unsupported := false
	for line := range strings.SplitSeq(string(data), "\n") {
		if len(r.Dependencies) >= maxEntries {
			break
		}
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := pin.FindStringSubmatch(line)
		if m == nil {
			unsupported = true
			continue
		}
		r.Dependencies = append(r.Dependencies, Dependency{Path: name, Ecosystem: "PyPI", Name: m[1], Version: m[2], Requirement: m[2], Direct: true})
	}
	if unsupported {
		r.Gaps = append(r.Gaps, name+": only exact unconditional Python pins supported")
	}
}
