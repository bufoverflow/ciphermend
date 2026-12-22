package repair

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/inventory"
)

// Guidance is an explanation, never a capability to publish or apply an edit.
type Guidance struct {
	Action     string   `json:"action"`
	Basis      string   `json:"basis"`
	Focus      string   `json:"focus"`
	ModelRole  string   `json:"model_role"`
	Sources    []string `json:"sources"`
	Sites      int      `json:"sites"`
	Callers    int      `json:"callers"`
	Incomplete bool     `json:"incomplete"`
}

var advisoryName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$`)
var releaseVersion = regexp.MustCompile(`^v?[0-9][A-Za-z0-9.+-]{0,100}$`)

func Recommend(p Candidate, report inventory.Report, modelState, note string) Guidance {
	f := p.Finding
	g := Guidance{Action: "Review the scoped change", Basis: "An operator supplied a source-pinned compatibility contract.", Focus: "Compare the original behavior with the regression test and verify callers.", ModelRole: "none", Sources: []string{}}
	g.Incomplete = report.ContextsTruncated || report.Coverage.Failed > 0
	// A manifest is not a call site. Count same-file uses for source repairs,
	// and only unambiguous provider matches for dependency recommendations.
	sites := map[int]bool{}
	for i, u := range report.Uses {
		if (f.Package == "" && f.Path != "" && u.Path == f.Path) || (f.Package != "" && (u.Provider == f.Package || strings.HasPrefix(u.Provider, f.Package+"/"))) {
			sites[i] = true
		}
	}
	g.Sites = len(sites)
	covered := map[int]bool{}
	callers := map[string]bool{}
	for _, c := range report.Contexts {
		matched := false
		for _, i := range c.Uses {
			if sites[i] {
				covered[i] = true
				matched = true
			}
		}
		if !matched {
			continue
		}
		g.Incomplete = g.Incomplete || c.Truncated
		for _, e := range c.Edges {
			if e.Caller != "" {
				callers[e.Caller] = true
			}
		}
	}
	g.Callers = len(callers)
	g.Incomplete = g.Incomplete || g.Sites == 0 || len(covered) != g.Sites
	switch {
	case p.Goal.GoTag():
		g.Action = "Restore the approved raw authentication tag output"
		g.Basis = "The source and output contract are pinned. Known answers use published RFC 4231 vectors."
		g.Focus = "Verify downstream readers, tag lengths, stored values and migration of prior encodings."
		if modelState == "program_accepted" {
			g.ModelRole = "proposed a typed encoding correction"
		} else if p.SourcePatch() && modelState == "source_accepted" {
			g.ModelRole = "wrote the Go function body for this repository"
		}
	case p.Goal != nil:
		g.Action = "Validate the generated digest implementation"
		g.Basis = "The operator pinned a byte-view contract and the original source. Independent expected values are computed in Go."
		g.Focus = "Confirm partial views and whole buffers, and identify consumers of stored digests."
		if modelState == "program_accepted" {
			g.ModelRole = "proposed a validated digest operation sequence"
		} else if p.SourcePatch() && modelState == "source_accepted" {
			g.ModelRole = "wrote the JavaScript function body for this repository"
			if p.Goal.PythonSource() {
				g.ModelRole = "wrote the Python function body for this repository"
			} else if p.Goal.TypeScriptSource() {
				g.ModelRole = "wrote the " + p.Goal.TSLanguage() + " Web Crypto statements for this repository"
			}
		}
	case p.Signature != nil && p.Signature.Valid():
		g.Sources = []string{"https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4", "https://csrc.nist.gov/pubs/fips/205/final"}
		g.Basis = "The reviewed artifact contract selects ES256 and " + p.Signature.To + ". The standards define the formats. They do not mandate this pairing."
		g.Action = "Deploy dual verification before changing issuance"
		g.Focus = "Validate issuer policy, both reader paths and peer support before canary issuance."
		if p.Impact.Blocked {
			g.Focus = "Resolve storage and transport limits before enabling dual issuance."
		}
		if modelState == "dual_verifier_proposed" {
			g.ModelRole = "proposed the reviewed dual verifier"
		} else if p.Signature.RequireModel {
			g.Action = "Wait for the required migration proposal"
		}
	case f.Advisory != "":
		g.Action = "Review advisory applicability"
		g.Basis = "A verified target and source record are required before upgrading."
		for _, finding := range append([]inventory.Finding{f}, p.Related...) {
			for _, source := range finding.Sources {
				if advisoryName.MatchString(source.ID) {
					g.Sources = append(g.Sources, "https://osv.dev/vulnerability/"+source.ID)
				}
			}
		}
		slices.Sort(g.Sources)
		g.Sources = slices.Compact(g.Sources)
		if f.Substantiated && advisoryName.MatchString(f.Advisory) && releaseVersion.MatchString(f.Fixed) && slices.Contains(g.Sources, "https://osv.dev/vulnerability/"+f.Advisory) {
			g.Action = "Validate the published update to " + f.Fixed
			g.Basis = "The selected package version matches the recorded advisory range. Runtime reachability still requires verification."
		}
		if modelState == "reviewed" {
			switch note {
			case "TEST_INTEROPERABILITY":
				g.Focus = "Exercise old and new clients against the proposed dependency version."
				g.ModelRole = "prioritized interoperability checks"
			case "CHECK_ROLLBACK":
				g.Focus = "Verify the rollback procedure and availability of a safe fallback version."
				g.ModelRole = "prioritized rollback checks"
			}
		}
	}
	return g
}

func (g Guidance) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Migration recommendation\n\n**%s.** %s %s\n\nThe local inventory links %d use sites and %d distinct static callers to this change.", g.Action, g.Basis, g.Focus, g.Sites, g.Callers)
	if g.Incomplete {
		b.WriteString(" Caller coverage is incomplete. Verify the affected paths manually.")
	}
	if g.ModelRole != "none" {
		b.WriteString(" The configured model " + g.ModelRole + ".")
	}
	for _, url := range g.Sources[:min(6, len(g.Sources))] {
		fmt.Fprintf(&b, "\n\n<%s>", url)
	}
	return b.String()
}
