package inventory

import (
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"

	"golang.org/x/mod/semver"
)

type npmState struct {
	lockHash, graph, section, integrity string
	legacy                              bool
}

type npmUpgrade struct {
	integrity, section, requirement string
	legacy                          bool
}

func simpleNPMLayout(root *os.Root) bool {
	for _, name := range []string{"npm-shrinkwrap.json", ".npmrc", "yarn.lock", "pnpm-lock.yaml"} {
		if _, err := root.Lstat(name); !errors.Is(err, fs.ErrNotExist) {
			return false
		}
	}
	return true
}

// Require a single unambiguous root dependency declaration. Other consumers
// of the same package require a full dependency solver and are inventory-only.
var npmSections = []string{"dependencies", "devDependencies", "optionalDependencies", "peerDependencies"}

func npmRequirement(root npmObject, name string) (section, requirement string) {
	for _, key := range npmSections {
		values := root.object(key)
		if values.has(name) {
			if section != "" {
				return "ambiguous", ""
			}
			section, requirement = key, values.text(name)
		}
	}
	return
}

// A declared requirement alone is insufficient evidence of an installed
// version. Keep the name and simple ranges, never file paths or registry URLs.
func (r *Report) npmManifest(path string, data []byte, locked bool) error {
	manifest, _, err := npmJSON(data, nil)
	if err != nil || locked {
		return err
	}
	r.Gaps = append(r.Gaps, path+": no usable package-lock.json in scope for npm resolution")
	names := make(map[string]bool)
	for _, section := range npmSections {
		for name := range manifest.object(section) {
			if SupportedNPM(name) {
				names[name] = true
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if len(r.Dependencies) >= maxEntries {
			break
		}
		_, req := npmRequirement(manifest, name)
		d := Dependency{Path: path, Ecosystem: "npm", Name: name, Direct: true}
		if npmSatisfies(req, strings.TrimLeft(req, "^~")) {
			d.Requirement = req
		}
		r.Dependencies = append(r.Dependencies, d)
	}
	return nil
}

func npmLocation(loc string) string {
	if !fs.ValidPath(loc) || len(loc) > 2048 || !strings.HasPrefix(loc, "node_modules/") {
		return ""
	}
	parts := strings.Split(strings.TrimPrefix(loc, "node_modules/"), "/node_modules/")
	for _, part := range parts {
		if len(part) > 214 || !npmName.MatchString(part) {
			return ""
		}
	}
	return parts[len(parts)-1]
}

// Keep the graph and installation behavior fixed. The registry version must
// have the same runtime edges and engine constraints as the locked package.
func npmGraph(o npmObject) string {
	if o.has("bin", "bundledDependencies", "bundleDependencies", "inBundle", "hasInstallScript", "gypfile", "workspaces", "overrides", "deprecated", "link") ||
		o.has("scripts") && o.object("scripts") == nil ||
		o.object("scripts").has("preinstall", "install", "postinstall", "prepare") {
		return ""
	}
	graph := npmObject{}
	for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies", "peerDependenciesMeta", "engines", "os", "cpu", "libc"} {
		if !o.has(field) {
			continue
		}
		if field == "os" || field == "cpu" || field == "libc" {
			if _, ok := o[field].([]any); !ok {
				return ""
			}
		} else {
			m := o.object(field)
			if m == nil {
				return ""
			}
			if len(m) == 0 {
				continue
			}
			if field != "peerDependenciesMeta" {
				for _, v := range m {
					if _, ok := v.(string); !ok {
						return ""
					}
				}
			}
		}
		graph[field] = o[field]
	}
	raw, _ := json.Marshal(graph)
	return digest(raw)
}

func npmRootMatches(manifest, root, lock npmObject) bool {
	if manifest == nil || root == nil || manifest.has("overrides", "workspaces", "bundledDependencies", "bundleDependencies") || root.has("workspaces") {
		return false
	}
	for _, key := range []string{"name", "version"} {
		if root.has(key) && root.text(key) != manifest.text(key) || lock.has(key) && lock.text(key) != manifest.text(key) {
			return false
		}
	}
	for _, key := range npmSections {
		if manifest.has(key) && manifest.object(key) == nil || !reflect.DeepEqual(manifest[key], root[key]) {
			return false
		}
	}
	return true
}

// This recipe recognizes only exact stable versions and complete caret or
// tilde expressions. A range is kept byte-for-byte if both versions satisfy it.
func npmSatisfies(req, v string) bool {
	if !npmRelease(v) {
		return false
	}
	if req == v {
		return true
	}
	if len(req) < 2 || (req[0] != '^' && req[0] != '~') || !npmRelease(req[1:]) {
		return false
	}
	minimum, current := "v"+req[1:], "v"+v
	if semver.Compare(current, minimum) < 0 {
		return false
	}
	if req[0] == '~' {
		return semver.MajorMinor(minimum) == semver.MajorMinor(current)
	}
	if semver.MajorMinor(minimum) == "v0.0" {
		return minimum == current
	}
	if semver.Major(minimum) == "v0" {
		return semver.MajorMinor(minimum) == semver.MajorMinor(current)
	}
	return semver.Major(minimum) == semver.Major(current)
}

func (r *Report) npmLock(dir *os.Root, name string, data []byte, opts Options) error {
	lock, _, err := npmJSON(data, nil)
	packages := lock.object("packages")
	legacy := lock["lockfileVersion"] == json.Number("2")
	if err != nil || packages == nil || len(packages) > maxEntries || (!legacy && lock["lockfileVersion"] != json.Number("3")) {
		return errors.New("expected npm lockfile v2 or v3")
	}
	root := packages.object("")
	var manifest npmObject
	var manifestHash string
	if name == "package-lock.json" && simpleNPMLayout(dir) && (opts.Include == nil || opts.Include("package.json")) {
		if raw, err := readFile(dir, "package.json"); err == nil {
			manifest, _, _ = npmJSON(raw, nil)
			manifestHash = digest(raw)
		}
	}
	editable := npmRootMatches(manifest, root, lock) && legacy == lock.has("dependencies")
	if !editable {
		r.Gaps = append(r.Gaps, name+": npm upgrade requires matching root manifests and a standalone npm layout")
	}
	refs := map[string]bool{}
	counts := map[string]int{}
	for loc := range packages {
		if loc == "" {
			continue
		}
		p := packages.object(loc)
		pkg := npmLocation(loc)
		if p == nil || pkg == "" || p.has("link") || (p.has("name") && p.text("name") != pkg) || version(p.text("version")) != "v"+p.text("version") {
			r.Gaps = append(r.Gaps, name+": npm aliases, links, workspaces or invalid versions are unsupported")
			editable = false
			continue
		}
		counts[pkg]++
		for _, key := range npmSections {
			if p.has(key) && p.object(key) == nil {
				editable = false
			}
			for dep := range p.object(key) {
				refs[dep] = true
			}
		}
	}
	lockHash := digest(data)
	for _, loc := range slices.Sorted(maps.Keys(packages)) {
		if len(r.Dependencies) >= maxEntries {
			break
		}
		p := packages.object(loc)
		pkg, v := npmLocation(loc), p.text("version")
		if loc == "" || pkg == "" || p.has("link") || (p.has("name") && p.text("name") != pkg) || version(v) != "v"+v {
			continue
		}
		section, req := npmRequirement(root, pkg)
		direct := section != "" && loc == "node_modules/"+pkg
		canonical := p.text("resolved") == npmTarball(pkg, v)
		state := &npmState{lockHash: lockHash, section: section, legacy: legacy}
		d := Dependency{Path: name, Location: loc, Ecosystem: "npm", Name: pkg, Version: v, Direct: direct, Resolved: true,
			Replaced: p.has("resolved") && !canonical, manifestSHA256: manifestHash, npm: state}
		if direct && npmSatisfies(req, v) {
			d.Requirement = req
		}
		if SupportedNPM(pkg) && editable && direct && counts[pkg] == 1 && !refs[pkg] && (section == "dependencies" || section == "devDependencies") &&
			d.Requirement != "" && canonical && validIntegrity(p.text("integrity")) {
			state.graph = npmGraph(p)
			state.integrity = p.text("integrity")
			d.editable = state.graph != ""
			if legacy {
				old := lock.object("dependencies").object(pkg)
				d.editable = d.editable && old.text("version") == v && old.text("integrity") == p.text("integrity") &&
					old.text("resolved") == p.text("resolved") && !old.has("dependencies") && reflect.DeepEqual(old["requires"], p["dependencies"])
			}
		}
		r.Dependencies = append(r.Dependencies, d)
	}
	return nil
}

func (d Dependency) npmProposal(target string, info, baseline npmReleaseInfo) *npmUpgrade {
	if !d.editable || d.npm == nil || info.metadata == nil || !npmRelease(target) || semver.Major("v"+d.Version) != semver.Major("v"+target) ||
		semver.Compare("v"+d.Version, "v"+target) >= 0 || npmGraph(info.metadata) != d.npm.graph {
		return nil
	}
	if baseline.metadata != nil && (baseline.metadata.object("dist").text("integrity") != d.npm.integrity || npmGraph(baseline.metadata) != d.npm.graph) {
		return nil
	}
	next := ""
	if d.Requirement == d.Version {
		next = target
	} else if !npmSatisfies(d.Requirement, target) {
		return nil
	}
	return &npmUpgrade{integrity: info.metadata.object("dist").text("integrity"), section: d.npm.section, requirement: next, legacy: d.npm.legacy}
}

func upgradeNPM(root string, f Finding) (map[string][]byte, error) {
	u := f.npm
	if u == nil || !SupportedNPM(f.Package) || f.Path != "package-lock.json" || !npmRelease(f.Fixed) || !validIntegrity(u.integrity) {
		return nil, errors.New("unsupported npm upgrade")
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	manifest, errM := readFile(dir, "package.json")
	lock, errL := readFile(dir, f.Path)
	if errM != nil || errL != nil || digest(manifest) != f.ManifestSHA256 || digest(lock) != f.LockSHA256 || !simpleNPMLayout(dir) {
		return nil, errors.New("stale npm manifest, layout or lockfile")
	}
	// Path segments are NUL-separated so scoped package names remain atomic.
	manifestEdits, lockEdits := map[string]string{}, map[string]string{}
	if u.requirement != "" {
		field := "\x00" + u.section + "\x00" + f.Package
		manifestEdits[field] = u.requirement
		lockEdits["\x00packages\x00"+field] = u.requirement
	}
	paths := []string{"\x00packages\x00node_modules/" + f.Package}
	if u.legacy {
		paths = append(paths, "\x00dependencies\x00"+f.Package)
	}
	for _, prefix := range paths {
		lockEdits[prefix+"\x00version"] = f.Fixed
		lockEdits[prefix+"\x00resolved"] = npmTarball(f.Package, f.Fixed)
		lockEdits[prefix+"\x00integrity"] = u.integrity
	}
	_, m, err := npmJSON(manifest, manifestEdits)
	if err != nil {
		return nil, err
	}
	_, l, err := npmJSON(lock, lockEdits)
	if err != nil {
		return nil, err
	}
	return map[string][]byte{"package.json": m, "package-lock.json": l}, nil
}
