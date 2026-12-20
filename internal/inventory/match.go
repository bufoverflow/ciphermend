package inventory

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// No private or arbitrary repository package names are sent to the feed.
func supported(pkg string) bool {
	switch pkg {
	case "golang.org/x/crypto", "filippo.io/edwards25519", "github.com/cloudflare/circl",
		"github.com/golang-jwt/jwt/v4", "github.com/golang-jwt/jwt/v5", "github.com/ProtonMail/go-crypto":
		return true
	}
	return false
}

// CheckTarget also queries the proposed version. Advisories introduced after
// the baseline version need not appear in the original OSV query.
func CheckTarget(ctx context.Context, opts Options, pkg, target string) error {
	identity := packageID{Ecosystem: "Go", Name: pkg}
	if SupportedNPM(pkg) && npmRelease(target) {
		identity.Ecosystem = "npm"
	} else if !supported(pkg) || version(target) == "" {
		return errors.New("invalid advisory target")
	}
	if opts.OSVURL != "" && opts.Catalog != nil {
		return errors.New("invalid target or advisory configuration")
	}
	var rows []record
	var err error
	if opts.Catalog != nil {
		rows, err = fromCatalog(opts.Catalog)
	} else {
		opts.PreviousIDs = nil
		rows, err = fetchRecords(ctx, opts, []query{{Package: identity, Version: strings.TrimPrefix(target, "v")}})
	}
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.Withdrawn != "" {
			continue
		}
		m := row.evaluate(identity, version(target))
		if m.hit || m.unknown || opts.OSVURL != "" {
			return errors.New("target version has active or ambiguous advisory evidence")
		}
	}
	return ctx.Err()
}

func version(v string) string {
	normalized := "v" + strings.TrimPrefix(v, "v")
	if semver.Canonical(normalized) != normalized {
		return ""
	}
	return normalized
}

type match struct {
	hit     bool
	fixed   string
	unknown bool
}

// Accept ordered introduced/fixed pairs. Unknown event forms and ambiguous
// orderings cannot supply a target. An open interval supplies no fix.
func interval(events []map[string]string, current string) match {
	var result match
	open := false
	prev := ""
	for _, event := range events {
		if len(event) != 1 {
			return match{unknown: true}
		}
		start, ok := event["introduced"]
		if ok {
			v := version(start)
			if start == "0" && prev == "" {
				v = "v0.0.0-0"
			}
			if v == "" || open || (prev != "" && semver.Compare(prev, v) >= 0) {
				return match{unknown: true}
			}
			open, prev = true, v
			continue
		}
		v := version(event["fixed"])
		if !open || v == "" || semver.Compare(prev, v) >= 0 {
			return match{unknown: true}
		}
		if semver.Compare(current, prev) >= 0 && semver.Compare(current, v) < 0 {
			result = match{hit: true, fixed: v}
		}
		open, prev = false, v
	}
	if open && semver.Compare(current, prev) >= 0 {
		return match{hit: true}
	}
	if len(events) == 0 {
		return match{unknown: true}
	}
	return result
}

func (rec record) evaluate(pkg packageID, current string) match {
	var result match
	for _, affected := range rec.Affected {
		if affected.Package != pkg {
			continue
		}
		if len(affected.Ranges) == 0 && len(affected.Versions) == 0 {
			result.unknown = true
		}
		for _, v := range affected.Versions {
			if version(v) == current {
				result.hit = true
			}
		}
		for _, rng := range affected.Ranges {
			if rng.Type != "SEMVER" {
				result.unknown = true
				continue
			}
			m := interval(rng.Events, current)
			if m.unknown {
				result.unknown = true
			}
			if m.hit {
				result.hit = true
				if semver.Compare(m.fixed, result.fixed) > 0 {
					result.fixed = m.fixed
				}
			}
		}
	}
	return result
}

func (r *Report) advisories(ctx context.Context, opts Options) error {
	if opts.OSVURL != "" && opts.Catalog != nil {
		return errors.New("choose one OSV source")
	}
	if opts.OSVURL == "" && opts.Catalog == nil {
		r.Gaps = append(r.Gaps, "No advisory source configured. Published advisory checks skipped.")
		return nil
	}
	var targets []Dependency
	var queries []query
	registry, err := npmCatalog(opts.NPMCatalog)
	if err != nil {
		return err
	}
	seen := make(map[query]bool)
	for _, d := range r.Dependencies {
		if d.Ecosystem == "npm" && (!d.Resolved || d.npm == nil) {
			continue
		}
		goModule := d.Ecosystem == "Go" && supported(d.Name)
		npmPackage := d.Ecosystem == "npm" && SupportedNPM(d.Name) && npmRelease(d.Version)
		if (!goModule && !npmPackage) || d.Replaced {
			r.Gaps = append(r.Gaps, "Advisory coverage is limited to selected public Go and npm cryptography packages.")
			continue
		}
		targets = append(targets, d)
		q := query{Package: packageID{Ecosystem: d.Ecosystem, Name: d.Name}, Version: strings.TrimPrefix(d.Version, "v")}
		if !seen[q] {
			queries = append(queries, q)
			seen[q] = true
		}
	}
	if len(targets) > maxRecords {
		return errors.New("too many advisory targets")
	}
	var records []record
	if opts.Catalog != nil {
		records, err = fromCatalog(opts.Catalog)
	} else {
		records, err = fetchRecords(ctx, opts, queries)
	}
	if err != nil {
		return err
	}
	var active []record
	for _, rec := range records {
		if rec.Withdrawn != "" {
			r.Withdrawn = append(r.Withdrawn, rec.ID)
			continue
		}
		active = append(active, rec)
	}
	slices.Sort(r.Withdrawn)
	slices.SortFunc(active, func(a, b record) int { return strings.Compare(a.ID, b.ID) })
	for _, d := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.evaluate(d, active, registry)
	}
	return nil
}

// Alias equivalence is transitive, including when several databases share
// only a CVE. Keep the full source list behind each canonical finding.
func groupAliases(records []record) map[string][]record {
	parent := make(map[string]string)
	find := func(id string) string {
		for parent[id] != "" {
			id = parent[id]
		}
		return id
	}
	for _, rec := range records {
		for _, id := range rec.Aliases {
			a, b := find(rec.ID), find(id)
			if a != b {
				parent[max(a, b)] = min(a, b)
			}
		}
	}
	groups := make(map[string][]record)
	for _, rec := range records {
		id := find(rec.ID)
		groups[id] = append(groups[id], rec)
	}
	return groups
}

func (r *Report) evaluate(d Dependency, records []record, registry map[string]npmReleaseInfo) {
	var applicable []record
	identity := packageID{Ecosystem: d.Ecosystem, Name: d.Name}
	current := version(d.Version)
	fixed := ""
	eligible := d.editable && d.Direct && (d.Ecosystem == "npm" || d.Version == d.Requirement) && current != ""
	for _, rec := range records {
		m := rec.evaluate(identity, current)
		if m.unknown {
			r.Gaps = append(r.Gaps, d.Path+": unsupported range for "+rec.ID)
			eligible = false
		}
		if !m.hit {
			continue
		}
		applicable = append(applicable, rec)
		if m.fixed == "" {
			eligible = false
		}
		if semver.Compare(m.fixed, fixed) > 0 {
			fixed = m.fixed
		}
	}
	if len(applicable) == 0 {
		return
	}
	// Choose one target for all current advisories on this requirement.
	// Refuse any proposal that another loaded record still covers.
	if !eligible || d.Ecosystem == "Go" && !compatible(d.Name, d.Version, fixed) {
		fixed = ""
	}
	if fixed != "" {
		for _, rec := range records {
			if m := rec.evaluate(identity, fixed); m.hit || m.unknown {
				fixed = ""
				break
			}
		}
	}
	rule := "osv-go-crypto"
	evidence := "declared minimum only, selected version unconfirmed"
	if d.Resolved {
		evidence = "selected Go module version"
	}
	var npm *npmUpgrade
	var lockHash, registryHash string
	if d.Ecosystem == "npm" {
		rule = "osv-npm-crypto"
		evidence = "npm lockfile entry " + d.Location
		lockHash = d.npm.lockHash
		fixed = strings.TrimPrefix(fixed, "v")
		if fixed != "" {
			info := registry[d.Name+"@"+fixed]
			registryHash = info.digest
			npm = d.npmProposal(fixed, info, registry[d.Name+"@"+d.Version])
			if npm == nil {
				r.Gaps = append(r.Gaps, d.Path+": need verified npm metadata and compatible dependency graph for "+d.Name+"@"+fixed)
				fixed = ""
			}
		}
	}
	if fixed == "" {
		r.Gaps = append(r.Gaps, d.Path+": no supported automatic upgrade for "+d.Name)
	}
	groups := groupAliases(applicable)
	for _, canonical := range slices.Sorted(maps.Keys(groups)) {
		ids := make(map[string]bool)
		var sources []Source
		for _, rec := range groups[canonical] {
			ids[rec.ID] = true
			for _, id := range rec.Aliases {
				ids[id] = true
			}
			sources = append(sources, Source{ID: rec.ID, Modified: rec.Modified, SHA256: rec.digest})
		}
		identityPath := d.Path
		if d.Location != "" {
			identityPath += "\x00" + d.Location
		}
		f := Finding{
			ID:     digest([]byte(strings.Join([]string{rule, identityPath, d.Name, canonical}, "\x00"))),
			RuleID: rule, Scope: "integration", Mechanism: "dependency-upgrade",
			Title:       "Review " + d.Name + " for " + canonical,
			Description: "A published advisory covers the recorded version. Runtime reachability is unknown. Verify the selected module graph and test compatibility before promotion.",
			Evidence:    fmt.Sprintf("%s covers %s %s (%s)", canonical, d.Name, d.Version, evidence),
			Path:        d.Path, Package: d.Name, Current: d.Version, Fixed: fixed, Substantiated: true, Resolved: d.Resolved,
			Advisory: canonical, Aliases: slices.Sorted(maps.Keys(ids)), Sources: sources, ManifestSHA256: d.manifestSHA256,
			LockSHA256: lockHash, RegistrySHA256: registryHash, npm: npm,
		}
		f.verified = f.binding()
		r.Findings = append(r.Findings, f)
	}
}

func compatible(pkg, current, fixed string) bool {
	return version(fixed) != "" && semver.Prerelease(fixed) == "" && semver.Major(current) == semver.Major(fixed) &&
		semver.Compare(fixed, current) > 0 && module.Check(pkg, fixed) == nil
}

func (f Finding) binding() [32]byte {
	data, _ := json.Marshal(f)
	return sha256.Sum256(data)
}
