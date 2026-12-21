package inventory

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
)

// CBOM exports CycloneDX 1.7 metadata with stable, content-derived references.
// Algorithm parameters and key material are never copied from expressions.
// A declared requirement is kept separate from a resolved component version.
func CBOM(r Report) ([]byte, error) {
	type property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	prop := func(name, value string) property { return property{"ciphermend:" + name, value} }
	type component struct {
		Ref        string            `json:"bom-ref"`
		Type       string            `json:"type"`
		Name       string            `json:"name"`
		Version    string            `json:"version,omitempty"`
		Crypto     map[string]string `json:"cryptoProperties,omitempty"`
		Properties []property        `json:"properties"`
	}
	var metadata []property
	for _, gap := range r.Gaps {
		metadata = append(metadata, prop("coverage-gap", gap))
	}
	coverage, _ := json.Marshal(r.Coverage)
	metadata = append(metadata, prop("coverage", string(coverage)))
	components := make([]component, 0, len(r.Uses)+len(r.Dependencies))
	seen := make(map[string]bool)
	add := func(c component) {
		if c.Ref == "" {
			data, _ := json.Marshal(c)
			c.Ref = "ciphermend-" + digest(data)
		}
		if !seen[c.Ref] {
			seen[c.Ref] = true
			components = append(components, c)
		}
	}
	// A package advisory applies to a manifest component. It does not
	// establish that any particular source occurrence is affected.
	type dependencyKey struct{ path, name, version string }
	links := map[dependencyKey][]string{}
	for _, f := range r.Findings {
		if osvFinding(f) {
			k := dependencyKey{f.Path, f.Package, f.Current}
			links[k] = append(links[k], f.ID)
		}
	}
	for k, ids := range links {
		slices.Sort(ids)
		links[k] = slices.Compact(ids)
	}
	for _, d := range r.Dependencies {
		c := component{Type: "library", Name: d.Name, Properties: []property{
			prop("ecosystem", d.Ecosystem), prop("manifest", d.Path), prop("resolved", strconv.FormatBool(d.Resolved)),
			prop("replaced", strconv.FormatBool(d.Replaced)),
		}}
		if d.Resolved {
			c.Version = d.Version
		}
		if d.Requirement != "" {
			c.Properties = append(c.Properties, prop("requirement", d.Requirement))
		}
		if !d.Replaced {
			for _, id := range links[dependencyKey{d.Path, d.Name, d.Version}] {
				c.Properties = append(c.Properties, prop("finding-id", id))
			}
		}
		add(c)
	}
	occurrenceLinks := make(map[string][]string)
	for d := range r.confirmedDecisions {
		occurrenceLinks[d.Occurrence] = append(occurrenceLinks[d.Occurrence], d.ID)
	}
	omittedHeaders := 0
	for _, u := range r.Uses {
		if u.Provider == "PEM" || u.Language == "Key material" {
			omittedHeaders++
			continue
		}
		asset := "algorithm"
		if u.Purpose == "transport security" {
			asset = "protocol"
		}
		c := component{Type: "cryptographic-asset", Name: u.Provider + "." + u.API, Crypto: map[string]string{"assetType": asset},
			Properties: []property{prop("location", fmt.Sprintf("%s:%d:%d", u.Path, u.Line, u.Column)),
				prop("consumer", u.Consumer), prop("purpose", u.Purpose), prop("evidence", u.Evidence)}}
		if u.ID != "" {
			c.Ref = u.ID
			c.Properties = append(c.Properties, prop("occurrence-id", u.ID))
			ids := occurrenceLinks[u.ID]
			slices.Sort(ids)
			for _, id := range slices.Compact(ids) {
				c.Properties = append(c.Properties, prop("finding-id", id))
			}
		}
		if u.Algorithm != "" {
			c.Name = u.Algorithm
			c.Properties = append(c.Properties, prop("provider", u.Provider), prop("api", u.API))
		}
		add(c)
	}
	if omittedHeaders > 0 {
		metadata = append(metadata, prop("coverage-gap", fmt.Sprintf("%d key or certificate headers omitted. Armor alone does not establish the algorithm or contents.", omittedHeaders)))
	}
	return json.MarshalIndent(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
		"metadata": map[string]any{"properties": metadata}, "components": components,
	}, "", "  ")
}
