// Package migration expands an approved, source-pinned verify-first change.
// Neither model text nor repository configuration supplies executable code.
package migration

import (
	_ "embed"
	"fmt"
	"path"
	"strings"
)

// Signature describes the wire formats, not just the key sizes. ES256
// is the fixed-width P-256 P1363 representation (RFC 7518 section 3.4).
type Signature struct {
	From            string `json:"from"`
	To              string `json:"to"`
	RequireModel    bool   `json:"require_model,omitempty"`
	MaxDualVerifyUS int64  `json:"max_dual_verify_us,omitempty"`
	MaxDualSignUS   int64  `json:"max_dual_sign_us,omitempty"`
}

// RawBytes follows FIPS 205, Table 2 for both approved hash families.
func (s Signature) RawBytes() int64 {
	name := strings.TrimPrefix(s.To, "SLH-DSA-SHA2-")
	if name == s.To {
		name = strings.TrimPrefix(s.To, "SLH-DSA-SHAKE-")
		if name == s.To {
			return 0
		}
	}
	switch name {
	case "128s":
		return 7856
	case "128f":
		return 17088
	case "192s":
		return 16224
	case "192f":
		return 35664
	case "256s":
		return 29792
	case "256f":
		return 49856
	}
	return 0
}

func (s Signature) Valid() bool {
	return s.From == "ES256" && s.RawBytes() > 0 && s.MaxDualSignUS >= 0 && s.MaxDualVerifyUS >= 0
}

func (s Signature) Metadata() map[string]string {
	return map[string]string{"task": "signature-migration", "from": s.From, "to": s.To, "stage": "dual-verify"}
}

func (s Signature) Rollout() string {
	return fmt.Sprintf("Deploy the dual verifier before issuing any new artifacts. Bind the version and trusted key pair to the same issuer and audience by policy. Require both ES256 and %s for v2. Never retry v2 as v1. Keep legacy verification on its existing, separately authorized path until old artifacts expire. Canary issuance only after peers, limits and rollback are verified. To roll back, pause new issuance and retain validation for outstanding versions.", s.To)
}

//go:embed verifier.mjs.tmpl
var verifier string

//go:embed test.mjs.tmpl
var regression string

const TestName = "TestDualSignature"

// Generate leaves legacy handling intact and adds a separate v2 entry point.
// The caller verifies the complete original file digest and both paths.
func (s Signature) Generate(src []byte, file string) ([]byte, []byte) {
	replace := strings.NewReplacer("@@source@@", path.Base(file), "@@type@@", strings.ToLower(s.To),
		"@@name@@", s.To, "@@bytes@@", fmt.Sprint(s.RawBytes()))
	return []byte(string(src) + "\n" + replace.Replace(verifier)), []byte(replace.Replace(regression))
}
