package inventory

import (
	"encoding/json"
	"fmt"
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
		data, _ := json.Marshal(c)
		c.Ref = "ciphermend-" + digest(data)
		if !seen[c.Ref] {
			seen[c.Ref] = true
			components = append(components, c)
		}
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
		add(c)
	}
	for _, u := range r.Uses {
		asset := "algorithm"
		if u.Purpose == "transport security" {
			asset = "protocol"
		}
		c := component{Type: "cryptographic-asset", Name: u.Provider + "." + u.API, Crypto: map[string]string{"assetType": asset},
			Properties: []property{prop("location", fmt.Sprintf("%s:%d:%d", u.Path, u.Line, u.Column)),
				prop("consumer", u.Consumer), prop("purpose", u.Purpose), prop("evidence", u.Evidence)}}
		if u.Algorithm != "" {
			c.Name = u.Algorithm
			c.Properties = append(c.Properties, prop("provider", u.Provider), prop("api", u.API))
		}
		add(c)
	}
	return json.MarshalIndent(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
		"metadata": map[string]any{"properties": metadata}, "components": components,
	}, "", "  ")
}
