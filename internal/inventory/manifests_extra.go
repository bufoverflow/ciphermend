package inventory

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

var (
	errManifest  = errors.New("invalid or unsupported package manifest")
	packagePart  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	exactVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}([.-](alpha|beta|rc|RC|M|Final|RELEASE)([.-]?[0-9]+)?)?$`)
)

// Declarations never establish installation, editability or advisory eligibility.
// Stage them locally so that malformed tails cannot yield partial inventories.
type declarations struct {
	path, ecosystem string
	remaining       int
	deps            []Dependency
	skipped         bool
}

func (d *declarations) add(name, version string, direct bool) error {
	d.remaining--
	if d.remaining < 0 {
		return errManifest
	}
	valid := packagePart.MatchString(name)
	v := version
	switch d.ecosystem {
	case "Maven", "Composer":
		separator := ":"
		if d.ecosystem == "Composer" {
			separator = "/"
			v = strings.TrimPrefix(v, "v")
		}
		a, b, found := strings.Cut(name, separator)
		valid = found && packagePart.MatchString(a) && packagePart.MatchString(b)
	}
	if !valid || len(version) > 64 || !exactVersion.MatchString(v) {
		d.skipped = true
		return nil
	}
	// A substring of a line can otherwise retain the entire original lockfile,
	// including private source URLs, as long as the inventory is in memory.
	version = strings.Clone(version)
	d.deps = append(d.deps, Dependency{
		Path: d.path, Ecosystem: d.ecosystem, Name: strings.Clone(name),
		Version: version, Requirement: version, Direct: direct,
	})
	return nil
}

func (r *Report) extraManifest(name, kind string, data []byte) error {
	if len(data) > maxFile || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return errManifest
	}
	d := declarations{path: name, remaining: maxEntries - len(r.Dependencies) - len(r.Uses)}
	var err error
	switch kind {
	case "Cargo.lock":
		d.ecosystem = "Cargo"
		err = d.cargo(data)
	case "pom.xml":
		d.ecosystem = "Maven"
		err = d.pom(data)
	case "Gemfile.lock":
		d.ecosystem = "RubyGems"
		err = d.gems(data)
	case "packages.lock.json", "composer.lock":
		root, _, e := npmJSON(data, nil)
		if e != nil {
			return errManifest
		}
		if kind == "composer.lock" {
			d.ecosystem = "Composer"
			err = d.composer(root)
		} else {
			d.ecosystem = "NuGet"
			err = d.nuget(root)
		}
	default:
		return errManifest
	}
	if err != nil {
		return errManifest
	}
	r.Dependencies = append(r.Dependencies, d.deps...)
	r.Gaps = append(r.Gaps, name+": "+d.ecosystem+" declarations only. Installed versions and advisory applicability are unverified.")
	if d.skipped {
		r.Gaps = append(r.Gaps, name+": unsupported package declarations omitted")
	}
	return nil
}

func (d *declarations) composer(root npmObject) error {
	for _, key := range []string{"packages", "packages-dev"} {
		if key == "packages-dev" && !root.has(key) {
			continue
		}
		entries, ok := root[key].([]any)
		if !ok {
			return errManifest
		}
		for _, entry := range entries {
			p, ok := entry.(npmObject)
			if !ok {
				return errManifest
			}
			if err := d.add(p.text("name"), p.text("version"), false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *declarations) nuget(root npmObject) error {
	groups := root.object("dependencies")
	if groups == nil || root["version"] != json.Number("1") && root["version"] != json.Number("2") {
		return errManifest
	}
	for _, framework := range slices.Sorted(maps.Keys(groups)) {
		packages := groups.object(framework)
		if packages == nil {
			return errManifest
		}
		for _, name := range slices.Sorted(maps.Keys(packages)) {
			p := packages.object(name)
			switch p.text("type") {
			case "Direct", "Transitive", "CentralTransitive":
				if err := d.add(name, p.text("resolved"), p.text("type") == "Direct"); err != nil {
					return err
				}
			default:
				d.skipped = true
			}
		}
	}
	return nil
}

// Restrict TOML to the generated Cargo.lock record syntax. In particular,
// never treat a package header inside a multiline string as a declaration.
var cargoString = regexp.MustCompile(`^"([^"\\]*)"$`)

func (d *declarations) cargo(data []byte) error {
	var fields map[string]string
	list, versioned := false, false
	flush := func() error {
		if fields["name"] == "" || fields["version"] == "" {
			return errManifest
		}
		return d.add(fields["name"], fields["version"], false)
	}
	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if list {
			if line == "]" {
				list = false
			} else if !cargoString.MatchString(strings.TrimSuffix(line, ",")) {
				return errManifest
			}
			continue
		}
		if line == "[[package]]" {
			if fields != nil && flush() != nil {
				return errManifest
			}
			fields = make(map[string]string)
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return errManifest
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		if fields == nil {
			if versioned || key != "version" || (val != "3" && val != "4") {
				return errManifest
			}
			versioned = true
			continue
		}
		if _, dup := fields[key]; dup {
			return errManifest
		}
		switch key {
		case "dependencies":
			if val != "[" && val != "[]" {
				return errManifest
			}
			fields[key], list = "", val == "["
		case "name", "version", "source", "checksum":
			m := cargoString.FindStringSubmatch(val)
			if m == nil {
				return errManifest
			}
			fields[key] = m[1]
		default:
			return errManifest
		}
	}
	if list {
		return errManifest
	}
	return flush()
}

// Read only top-level entries of GEM specs. Nested constraints, PATH, GIT,
// remote URLs and platform metadata do not describe portable exact versions.
func (d *declarations) gems(data []byte) error {
	var gem, specs, found bool
	for raw := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")
		if line == "" {
			continue
		}
		if line[0] != ' ' {
			gem, specs = line == "GEM", false
			continue
		}
		if !gem {
			continue
		}
		if line == "  specs:" {
			specs, found = true, true
			continue
		}
		if !specs || !strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "     ") {
			continue
		}
		name, v, ok := strings.Cut(line[4:], " (")
		if !ok || !strings.HasSuffix(v, ")") {
			d.skipped = true
			continue
		}
		if err := d.add(name, strings.TrimSuffix(v, ")"), false); err != nil {
			return err
		}
	}
	if !found {
		return errManifest
	}
	return nil
}

// Read direct project/dependencies entries only. Do not evaluate properties,
// parent POMs, profiles or plugins. Reject DTDs and foreign namespaces.
func (d *declarations) pom(data []byte) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var stack []string
	var ns string
	var seen bool
	var dep map[string]string
	var value strings.Builder
	for count := 0; count < 250000; count++ {
		tok, err := dec.Token()
		if err == io.EOF && seen && len(stack) == 0 {
			return nil
		}
		if err != nil {
			return errManifest
		}
		switch t := tok.(type) {
		case xml.Directive:
			return errManifest
		case xml.ProcInst:
			if t.Target != "xml" || seen {
				return errManifest
			}
		case xml.StartElement:
			if len(stack) == 0 {
				ns = t.Name.Space
				if seen || t.Name.Local != "project" || ns != "" && ns != "http://maven.apache.org/POM/4.0.0" {
					return errManifest
				}
				seen = true
			}
			if len(stack) >= 64 || t.Name.Space != ns {
				return errManifest
			}
			stack = append(stack, t.Name.Local)
			if len(stack) == 3 && stack[1] == "dependencies" && stack[2] == "dependency" {
				dep = map[string]string{}
			}
			if dep != nil && len(stack) == 4 {
				value.Reset()
			}
			if dep != nil && len(stack) == 5 && coordinate(stack[3]) {
				return errManifest
			}
		case xml.CharData:
			if len(stack) == 0 && len(bytes.TrimSpace(t)) != 0 {
				return errManifest
			}
			if dep != nil && len(stack) == 4 && coordinate(stack[3]) {
				value.Write(t)
			}
		case xml.EndElement:
			if dep != nil && len(stack) == 4 && coordinate(stack[3]) {
				if _, dup := dep[stack[3]]; dup {
					return errManifest
				}
				dep[stack[3]] = strings.TrimSpace(value.String())
			}
			if dep != nil && len(stack) == 3 {
				if err := d.add(dep["groupId"]+":"+dep["artifactId"], dep["version"], true); err != nil {
					return err
				}
				dep = nil
			}
			stack = stack[:len(stack)-1]
		}
	}
	return errManifest
}

func coordinate(field string) bool {
	return field == "groupId" || field == "artifactId" || field == "version"
}
