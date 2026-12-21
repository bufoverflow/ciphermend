// Package impact compares operator-declared signature widths with local storage
// and transport hints. It never runs repository code or infers a crypto migration.
package impact

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"
)

// Coverage describes the bounds of a static snapshot, not production reachability.
type Coverage struct {
	Scanned     int  `json:"scanned"`
	Excluded    int  `json:"excluded"`
	Unsupported int  `json:"unsupported"`
	Failed      int  `json:"failed"`
	Truncated   bool `json:"truncated"`
}

type Constraint struct {
	Path  string `json:"path"`
	Line  int    `json:"line"`
	Kind  string `json:"kind"`
	Limit int64  `json:"limit,omitempty"` // Zero means no usable positive literal.
	Field int64  `json:"field,omitempty"` // Protobuf field number, never its capacity.
}

type ScanResult struct {
	Coverage    Coverage
	Constraints []Constraint
}

type Check struct {
	Constraint
	Required int64  `json:"required,omitempty"`
	Result   string `json:"result"`
}

// Sizes are per signature or combined rollout payload. Framing is excluded.
type Sizes struct {
	Raw       int64 `json:"raw_bytes"`
	Base64URL int64 `json:"base64url_bytes"`
	Base64    int64 `json:"base64_bytes"`
	Hex       int64 `json:"hex_bytes"`
}

type Report struct {
	Coverage Coverage `json:"coverage"`
	Before   Sizes    `json:"before"`
	After    Sizes    `json:"after"`
	Rollout  Sizes    `json:"rollout"`
	Checks   []Check  `json:"checks,omitempty"`
	Blocked  bool     `json:"blocked"`
}

func sizes(n int64) Sizes {
	// Cap inputs well beyond practical signature sizes to keep differences,
	// Base64 expansion, and protobuf varint calculations in range.
	if n <= 0 || n > 1<<30 {
		return Sizes{}
	}
	return Sizes{n, (4*n + 2) / 3, 4 * ((n + 2) / 3), 2 * n}
}

const (
	sqlBinary = "SQL binary column"
	sqlText   = "SQL text column (characters)"
	protoRaw  = "Protobuf bytes field"
	protoText = "Protobuf string field"
	apiText   = "API string (characters)"
	apiBase64 = "API Base64 string (characters)"
	header    = "HTTP header / token"
	body      = "API body or message"
	mtu       = "Network MTU"
)

func (c Constraint) check(s Sizes) Check {
	k := Check{Constraint: c, Result: "unknown"}
	if s.Raw == 0 {
		return k
	}
	// The containing message, token claims, key IDs, header framing and other
	// overhead are not known. Only a literal binary field can prove a local fit.
	var exact bool
	switch c.Kind {
	case sqlBinary, protoRaw:
		k.Required, exact = s.Raw, true
	case apiBase64:
		k.Required = s.Base64
	case sqlText, protoText, apiText, header:
		k.Required = s.Base64URL
	case body, mtu:
		k.Required = s.Raw
	}
	switch {
	case c.Limit <= 0 || k.Required == 0:
		k.Result = "review"
	case k.Required > c.Limit:
		k.Result = "likely over limit"
		if exact {
			k.Result = "exceeds"
		}
	case exact:
		k.Result = "fits field"
	default:
		k.Result = "review"
	}
	return k
}

// Assess receives raw widths from the reviewed migration plan. Pass the larger
// signature when readers accept either version, or combined bytes when both
// travel. Zeroes indicate an ordinary repair with no declared size contract.
func (s ScanResult) Assess(before, after, rollout int64) Report {
	r := Report{Coverage: s.Coverage, Before: sizes(before), After: sizes(after), Rollout: sizes(rollout)}
	migration := before != 0 || after != 0 || rollout != 0
	complete := r.Before.Raw > 0 && r.After.Raw > 0 && r.Rollout.Raw >= max(before, after)
	r.Blocked = migration && (!complete || s.Coverage.Truncated || s.Coverage.Failed > 0 || len(s.Constraints) == 0)
	for _, c := range s.Constraints {
		k := c.check(r.Rollout)
		r.Checks = append(r.Checks, k)
		if migration && k.Result != "fits field" {
			r.Blocked = true
		}
	}
	return r
}

// Encode even markup, mentions, control characters and bidi markers in paths.
// Only local, fixed labels and numbers accompany paths in the published body.
func displayPath(path string) string {
	var b strings.Builder
	for i := 0; i < len(path); i++ {
		if b.Len() >= 160 {
			b.WriteString("...")
			break
		}
		c := path[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("/._-", rune(c)) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func number(n int64) string {
	if n <= 0 {
		return "unknown"
	}
	return fmt.Sprint(n)
}

func (k Check) detail() string {
	if k.Required <= 0 {
		return "unknown"
	}
	if k.Kind == protoRaw && k.Field > 0 {
		n := k.Required + int64(len(binary.AppendUvarint(nil, uint64(k.Field)<<3|2))+len(binary.AppendUvarint(nil, uint64(k.Required))))
		return fmt.Sprintf("%d B (%d B on wire)", k.Required, n)
	}
	if k.Kind == mtu && k.Limit > 0 {
		return fmt.Sprintf("%d B (≥%d uncompressed packets)", k.Required, 1+(k.Required-1)/k.Limit)
	}
	return fmt.Sprint(k.Required)
}

// Markdown bounds the PR body independently of the total findings count.
func (r Report) Markdown() string {
	var b strings.Builder
	b.WriteString("## Compute & Storage Impact Diff\n\n")
	if r.Before.Raw == 0 && r.After.Raw == 0 && r.Rollout.Raw == 0 {
		b.WriteString("Signature size change unknown. No usable width contract was supplied.\n\n")
	} else {
		b.WriteString("| Bytes per value | Before | Target | Target delta | Rollout |\n|---|---:|---:|---:|---:|\n")
		row := func(label string, before, after, rollout int64) {
			diff := "unknown"
			if before > 0 && after > 0 {
				diff = fmt.Sprintf("%+d", after-before)
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", label, number(before), number(after), diff, number(rollout))
		}
		row("Raw", r.Before.Raw, r.After.Raw, r.Rollout.Raw)
		row("Base64url, unpadded", r.Before.Base64URL, r.After.Base64URL, r.Rollout.Base64URL)
		row("Base64, padded", r.Before.Base64, r.After.Base64, r.Rollout.Base64)
		row("Hex", r.Before.Hex, r.After.Hex, r.Rollout.Hex)
		b.WriteString("\nEach estimate assumes one encoded value. ")
		if r.Before.Raw > 0 && r.After.Raw > 0 && r.Rollout.Raw == r.Before.Raw+r.After.Raw {
			fmt.Fprintf(&b, "Encoding each signature separately requires %d B in unpadded Base64url or %d B in padded Base64. ", r.Before.Base64URL+r.After.Base64URL, r.Before.Base64+r.After.Base64)
		}
		b.WriteString("Allow additional space for framing, claims, identifiers and indexes. Check the deployed path MTU and peer limits.\n\n")
	}
	if r.Blocked {
		b.WriteString("**Migration needs review.** Verify missing widths, capacity, encoding and rollout limits before promotion.\n\n")
	}
	c := r.Coverage
	fmt.Fprintf(&b, "Static hints from %d files. %d excluded, %d unsupported, %d unreadable or invalid. ", c.Scanned, c.Excluded, c.Unsupported, c.Failed)
	if c.Truncated {
		b.WriteString("Scan budget reached. ")
	}
	b.WriteString("Field use, runtime configuration and remote limits are unverified.\n")
	if len(r.Checks) > 0 {
		checks := append([]Check(nil), r.Checks...)
		priority := func(c Check) int {
			switch c.Result {
			case "exceeds":
				return 0
			case "likely over limit":
				return 1
			default:
				return 2
			}
		}
		sort.SliceStable(checks, func(i, j int) bool { return priority(checks[i]) < priority(checks[j]) })
		b.WriteString("\n| Location | Constraint | Limit | Rollout estimate | Result |\n|---|---|---:|---:|---|\n")
		for _, k := range checks[:min(12, len(checks))] {
			fmt.Fprintf(&b, "| `%s:%d` | %s | %s | %s | %s |\n", displayPath(k.Path), k.Line, k.Kind, number(k.Limit), k.detail(), k.Result)
		}
		if len(checks) > 12 {
			fmt.Fprintf(&b, "\n%d additional constraints in the impact report.\n", len(checks)-12)
		}
		b.WriteString("\nLimits are in bytes unless marked as characters. Text and bearer estimates use unpadded Base64url unless explicitly marked Base64. Uncompressed payload estimates exclude transport overhead.\n")
	} else {
		b.WriteString("No supported signature storage, API, token or transport constraint found in scope.\n")
	}
	b.WriteString("\nProduction CPU, peak memory and latency require paired workload benchmarks, including both verification paths during rollout.\n")
	return b.String()
}
