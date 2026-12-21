package inventory

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
)

// identify runs after context indexing. Source positions, argument values and
// neighboring calls are deliberately absent from the occurrence identity.
// The duplicate ordinal only counts equivalent calls in the same definition.
func (r *Report) identify() error {
	type identity struct{ Path, Language, Consumer, Provider, API, Algorithm string }
	counts := make(map[identity]int)
	seen := make(map[string]bool)
	for i := range r.Uses {
		u := &r.Uses[i]
		if !fs.ValidPath(u.Path) || u.Path == "." {
			return errors.New("invalid occurrence path")
		}
		key := identity{u.Path, u.Language, u.Consumer, u.Provider, u.API, u.Algorithm}
		counts[key]++
		b, err := json.Marshal([]any{"ciphermend:occurrence:v1", key, counts[key]})
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		id := "CP-" + base32.StdEncoding.EncodeToString(h[:])[:10]
		if seen[id] {
			return errors.New("ambiguous occurrence identifier")
		}
		seen[id] = true
		u.ID = id
	}
	return nil
}

func osvFinding(f Finding) bool {
	return f.Substantiated && f.Scope == "integration" && f.Mechanism == "dependency-upgrade" &&
		len(f.Sources) > 0 && validID.MatchString(f.Advisory) &&
		(f.RuleID == "osv-go-crypto" && supported(f.Package) || f.RuleID == "osv-npm-crypto" && SupportedNPM(f.Package))
}

// Only a live, confirmed decision on a matching observation may appear in
// exports. Neither a stored plan nor a decision from another registry suffices.
func (r Report) confirmedDecisions(yield func(Decision, Use) bool) {
	if r.Registry == nil || !r.Registry.Expires.After(time.Now()) || len(r.Decisions) == 0 {
		return
	}
	occurrences := make(map[string]int, len(r.Uses))
	for i, u := range r.Uses {
		if u.ID != "" && u.Provider != "PEM" && u.Language != "Key material" {
			occurrences[u.ID] = i
		}
	}
	for _, d := range r.Decisions {
		i, ok := occurrences[d.Occurrence]
		if !ok || d.State != "confirmed" || d.RegistryDigest != r.Registry.Digest || !d.Verified() {
			continue
		}
		u := r.Uses[i]
		if u.Path == d.Path && strings.ToUpper(u.Algorithm) == d.Algorithm && !yield(d, u) {
			return
		}
	}
}

// SARIF only exports advisory matches from a live scan. Inventory observations,
// persisted reports, recipe prose and investigation details have no authority
// to produce public alerts. Never interpolate source text or raw feed messages.
func SARIF(r Report) ([]byte, error) {
	type alert struct {
		rule, description, path, message string
		line                             int
	}
	byID := make(map[string]alert)
	for _, f := range r.Findings {
		if osvFinding(f) && f.verified == f.binding() {
			version := "declared"
			if f.Resolved {
				version = "resolved"
			}
			byID[f.ID] = alert{
				rule: f.RuleID, description: "Public cryptographic dependency advisory", path: f.Path,
				message: fmt.Sprintf("Advisory %s covers the %s version of %s. Runtime reachability is unknown.", f.Advisory, version, f.Package),
			}
		}
	}
	for d, u := range r.confirmedDecisions {
		byID[d.ID] = alert{
			rule: "registry-algorithm", description: "Confirmed cryptographic algorithm advisory", path: d.Path, line: u.Line,
			message: fmt.Sprintf("Advisory %s covers %s. Review this occurrence and its security purpose.", d.Advisory, d.Algorithm),
		}
	}
	if len(byID) > 25000 {
		return nil, errors.New("SARIF result limit exceeded")
	}
	type obj = map[string]any
	rules := []obj{}
	results := make([]obj, 0, len(byID))
	ruleSeen := map[string]bool{}
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		f := byID[id]
		if !fs.ValidPath(f.path) || f.path == "." || strings.ContainsAny(f.path, "\\:\x00\r\n") {
			return nil, errors.New("invalid SARIF artifact path")
		}
		if !ruleSeen[f.rule] {
			rules = append(rules, obj{"id": f.rule, "shortDescription": obj{"text": f.description}})
			ruleSeen[f.rule] = true
		}
		location := obj{"artifactLocation": obj{"uri": (&url.URL{Path: f.path}).EscapedPath()}}
		if f.line > 0 {
			location["region"] = obj{"startLine": f.line}
		}
		results = append(results, obj{
			"ruleId": f.rule, "level": "warning",
			"message":             obj{"text": f.message},
			"partialFingerprints": obj{"ciphermend/v1": id},
			"locations":           []obj{{"physicalLocation": location}},
		})
	}
	return json.Marshal(obj{"version": "2.1.0", "runs": []obj{{
		"tool": obj{"driver": obj{"name": "Ciphermend", "rules": rules}}, "results": results,
	}}})
}
