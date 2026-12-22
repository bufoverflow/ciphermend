package inventory

import (
	"bytes"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

var (
	pythonPin       = regexp.MustCompile(`^([a-zA-Z0-9._-]+)(?:\[[a-zA-Z0-9._,-]+\])?\s*==\s*([0-9][a-zA-Z0-9.+_-]*)$`)
	pythonVersion   = regexp.MustCompile(`^[0-9]+(\.[0-9]+)*((a|b|rc|\.post|\.dev)[0-9]+)?(\+[a-zA-Z0-9]+([._-][a-zA-Z0-9]+)*)?$`)
	pythonSeparator = regexp.MustCompile(`[-_.]+`)
)

// These are declarations, never proof of installation or permission to
// upgrade. Do not run setup.py, resolve includes or copy indexes, hashes,
// environment markers, URLs, credentials or arbitrary version expressions.
func (r *Report) pythonManifest(name, kind string, data []byte) error {
	if len(data) > maxFile || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return errManifest
	}
	d := declarations{path: name, ecosystem: "PyPI", remaining: maxEntries - len(r.Dependencies) - len(r.Uses)}
	switch kind {
	case "requirements.txt", "requirements.in":
		for raw := range strings.SplitSeq(string(data), "\n") {
			line, _, _ := strings.Cut(raw, "#")
			if line = strings.TrimSpace(line); line != "" {
				d.pythonRequirement(line)
			}
		}
	case "Pipfile.lock":
		root, _, err := npmJSON(data, nil)
		if err != nil || !root.has("default", "develop") {
			return errManifest
		}
		for _, key := range []string{"default", "develop"} {
			group := root.object(key)
			if root.has(key) && group == nil {
				return errManifest
			}
			for _, pkg := range slices.Sorted(maps.Keys(group)) {
				item := group.object(pkg)
				if item.has("git", "path", "file", "markers") || !strings.HasPrefix(item.text("version"), "==") {
					d.skipped = true
					continue
				}
				d.pythonPin(pkg, strings.TrimPrefix(item.text("version"), "=="), false)
			}
		}
	default:
		var root map[string]any
		if toml.Unmarshal(data, &root) != nil {
			return errManifest
		}
		if err := d.pythonTOML(root, kind); err != nil {
			return err
		}
	}
	if d.remaining < 0 {
		return errManifest
	}
	r.Dependencies = append(r.Dependencies, d.deps...)
	r.Gaps = append(r.Gaps, name+": Python declarations only. Installation, target environment and advisory applicability are unverified.")
	if d.skipped {
		r.Gaps = append(r.Gaps, name+": only exact unconditional Python pins supported")
	}
	return nil
}

func (d *declarations) pythonRequirement(line string) {
	m := pythonPin.FindStringSubmatch(line)
	if m == nil {
		d.skipped = true
		return
	}
	d.pythonPin(m[1], m[2], true)
}

func (d *declarations) pythonPin(pkg, version string, direct bool) {
	d.remaining--
	if d.remaining < 0 || !packagePart.MatchString(pkg) || len(version) > 64 || !pythonVersion.MatchString(version) {
		d.skipped = true
		return
	}
	pkg = pythonSeparator.ReplaceAllString(strings.ToLower(pkg), "-")
	if strings.HasSuffix(pkg, "-") {
		d.skipped = true
		return
	}
	version = strings.Clone(version)
	d.deps = append(d.deps, Dependency{Path: d.path, Ecosystem: d.ecosystem, Name: pkg, Version: version, Requirement: version, Direct: direct})
}

func (d *declarations) pythonTOML(root map[string]any, kind string) error {
	// Use exact, case-sensitive keys. Never interpret arbitrary tool tables
	// as dependencies. Lockfile entries may include transitive packages.
	switch kind {
	case "uv.lock", "poetry.lock", "pylock.toml":
		key := "package"
		if kind == "pylock.toml" {
			key = "packages"
		}
		items, ok := root[key].([]any)
		if !ok {
			return errManifest
		}
		for _, item := range items {
			entry, ok := item.(map[string]any)
			if !ok {
				return errManifest
			}
			name, _ := entry["name"].(string)
			version, _ := entry["version"].(string)
			source, _ := entry["source"].(map[string]any)
			if entry["directory"] != nil || entry["vcs"] != nil || entry["archive"] != nil ||
				(entry["source"] != nil && source["registry"] == nil && source["type"] != "legacy") {
				d.skipped = true
				continue
			}
			d.pythonPin(name, version, false)
		}
	case "Pipfile":
		for _, key := range []string{"packages", "dev-packages"} {
			d.pythonTable(root[key], false)
		}
	case "pyproject.toml":
		project, _ := root["project"].(map[string]any)
		d.pythonList(project["dependencies"])
		for _, raw := range []any{project["optional-dependencies"], root["dependency-groups"]} {
			groups, ok := raw.(map[string]any)
			if raw != nil && !ok {
				return errManifest
			}
			for _, group := range slices.Sorted(maps.Keys(groups)) {
				d.pythonList(groups[group])
			}
		}
		tool, _ := root["tool"].(map[string]any)
		poetry, _ := tool["poetry"].(map[string]any)
		d.pythonTable(poetry["dependencies"], true)
		d.pythonTable(poetry["dev-dependencies"], true)
		groups, _ := poetry["group"].(map[string]any)
		for _, key := range slices.Sorted(maps.Keys(groups)) {
			group, _ := groups[key].(map[string]any)
			d.pythonTable(group["dependencies"], true)
		}
	default:
		return errManifest
	}
	return nil
}

func (d *declarations) pythonList(raw any) {
	list, ok := raw.([]any)
	if raw != nil && !ok {
		d.skipped = true
	}
	for _, v := range list {
		line, _ := v.(string)
		d.pythonRequirement(strings.TrimSpace(line))
	}
}

func (d *declarations) pythonTable(raw any, poetry bool) {
	table, ok := raw.(map[string]any)
	if raw != nil && !ok {
		d.skipped = true
	}
	for _, name := range slices.Sorted(maps.Keys(table)) {
		if poetry && name == "python" {
			continue
		}
		v, _ := table[name].(string)
		if !poetry && !strings.HasPrefix(v, "==") {
			d.skipped = true
			continue
		}
		d.pythonPin(name, strings.TrimPrefix(v, "=="), true)
	}
}
