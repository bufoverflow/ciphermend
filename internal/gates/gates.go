// Package gates verifies independent, short-lived evidence for a specific
// core-library patch. Worker results and model responses are separate inputs
// to the controller. Neither can issue this evidence.
package gates

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	MaxBundleBytes = 1 << 20
	maxEntries     = 256
	maxLifetime    = 7 * 24 * time.Hour
	domain         = "ciphermend:core-gates:v1\n"
)

// Subject identifies a reproducible patch across retries. Policy includes the
// verification policy version and trust root. Files binds the complete edits.
type Subject struct {
	Repository int64  `json:"repository"`
	Base       string `json:"base"`
	Key        string `json:"key"`
	Files      string `json:"files"`
	Profile    string `json:"profile"`
	Image      string `json:"image"`
	Policy     string `json:"policy"`
}

var (
	basePattern    = regexp.MustCompile(`^[0-9a-f]{40}$`)
	keyPattern     = regexp.MustCompile(`^[0-9a-f]{32}([0-9a-f]{32})?$`)
	digestPattern  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	profilePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	imagePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9._:/-]{0,254}@sha256:[a-f0-9]{64}$`)
)

func (s Subject) valid() bool {
	return s.Repository > 0 && basePattern.MatchString(s.Base) && keyPattern.MatchString(s.Key) &&
		digestPattern.MatchString(s.Files) && profilePattern.MatchString(s.Profile) &&
		imagePattern.MatchString(s.Image) && digestPattern.MatchString(s.Policy)
}

// Checks has a fixed set of mandatory rows. Negative certifies that the
// verifier checked applicability and ran every applicable negative vector.
type Checks struct {
	KnownAnswer  string `json:"known_answer"`
	Negative     string `json:"negative"`
	Differential string `json:"differential"`
	ConstantTime string `json:"constant_time"`
	PatchReview  string `json:"patch_review"`
}

func (c Checks) valid() bool {
	for _, status := range []string{c.KnownAnswer, c.Negative, c.Differential, c.ConstantTime, c.PatchReview} {
		switch status {
		case "pass", "fail", "not-run":
		default:
			return false
		}
	}
	return true
}

func (c Checks) passed() bool {
	return c == (Checks{"pass", "pass", "pass", "pass", "pass"})
}

type Attestation struct {
	Subject Subject   `json:"subject"`
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
	Checks  Checks    `json:"checks"`
}

// SigningBytes is the versioned Ed25519 message for the independent verifier.
// The wire format uses compact encoding/json field order and UTC timestamps.
func (a Attestation) SigningBytes() []byte {
	body, err := json.Marshal(a)
	if err != nil {
		return nil
	}
	return append([]byte(domain), body...)
}

type Entry struct {
	Attestation Attestation `json:"attestation"`
	Signature   []byte      `json:"signature"`
}

// Report contains only controller-generated summaries. Passed rechecks the
// lifetime of a trusted report. Always Evaluate the signed evidence for writes.
type Report struct {
	Subject Subject   `json:"subject"`
	Issued  time.Time `json:"issued"`
	Expires time.Time `json:"expires"`
	Checks  Checks    `json:"checks"`
	Reason  string    `json:"reason,omitempty"`
}

func current(issued, expires, now time.Time) bool {
	return !issued.IsZero() && !issued.After(now) && now.Before(expires) && expires.Sub(issued) <= maxLifetime
}

func (r *Report) Passed(now time.Time) bool {
	return r != nil && r.Reason == "" && r.Subject.valid() && current(r.Issued, r.Expires, now) && r.Checks.passed()
}

// Verify the exact canonical field names, ordering and presence. Round-trip
// comparison also rejects duplicate keys, null fields, aliases and extra JSON.
// Decode incrementally so a long array of tiny entries cannot inflate memory.
func parse(bundle []byte) ([]Entry, bool) {
	if len(bundle) == 0 || len(bundle) > MaxBundleBytes {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(bundle))
	d.DisallowUnknownFields()
	if token, err := d.Token(); err != nil || token != json.Delim('[') {
		return nil, false
	}
	var entries []Entry
	seen := make(map[Subject]bool)
	for d.More() {
		var e Entry
		if len(entries) >= maxEntries || d.Decode(&e) != nil {
			return nil, false
		}
		a := e.Attestation
		if !a.Subject.valid() || seen[a.Subject] || !a.Checks.valid() || len(e.Signature) != ed25519.SignatureSize ||
			a.Issued.Location() != time.UTC || a.Expires.Location() != time.UTC {
			return nil, false
		}
		seen[a.Subject] = true
		entries = append(entries, e)
	}
	canonical, err := json.Marshal(entries)
	var compact bytes.Buffer
	if err != nil || json.Compact(&compact, bundle) != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return nil, false
	}
	return entries, true
}

// Evaluate accepts evidence only from the operator's pinned public key. A
// bundle may cover multiple subjects, but no subject can appear twice.
func Evaluate(subject Subject, publicKey string, bundle []byte, now time.Time) *Report {
	r := &Report{Subject: subject, Checks: Checks{"not-run", "not-run", "not-run", "not-run", "not-run"}}
	if publicKey == "" || len(bundle) == 0 {
		r.Reason = "Independent core verification is required."
		return r
	}
	r.Reason = "Independent core evidence is invalid."
	if !subject.valid() || len(publicKey) != base64.StdEncoding.EncodedLen(ed25519.PublicKeySize) {
		return r
	}
	key, err := base64.StdEncoding.Strict().DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return r
	}
	entries, ok := parse(bundle)
	if !ok {
		return r
	}
	var match *Attestation
	for _, e := range entries {
		a := e.Attestation
		if !ed25519.Verify(key, a.SigningBytes(), e.Signature) {
			return r
		}
		if a.Subject == subject {
			match = &a
		}
	}
	if match == nil {
		r.Reason = "Independent evidence does not match the current patch."
		return r
	}
	if !current(match.Issued, match.Expires, now) {
		r.Reason = "Independent evidence needs a current verification window."
		return r
	}
	r.Issued, r.Expires, r.Checks = match.Issued, match.Expires, match.Checks
	r.Reason = ""
	if !r.Checks.passed() {
		r.Reason = "Independent core gates failed or were not run."
	}
	return r
}

// Markdown deliberately omits signed payloads, identifiers and reviewer text.
func (r *Report) Markdown() string {
	c := Checks{"not-run", "not-run", "not-run", "not-run", "not-run"}
	if r != nil && r.Checks.valid() {
		c = r.Checks
	}
	var out strings.Builder
	out.WriteString("## Independent core verification\n\n| Gate | Status | Evidence required |\n| --- | --- | --- |\n")
	fmt.Fprintf(&out, "| Known-answer vectors | %s | Published expected outputs |\n", c.KnownAnswer)
	fmt.Fprintf(&out, "| Negative vectors | %s | All applicable rejection cases |\n", c.Negative)
	fmt.Fprintf(&out, "| Differential checks | %s | Independent implementation |\n", c.Differential)
	fmt.Fprintf(&out, "| Constant-time review | %s | Tool or review checklist |\n", c.ConstantTime)
	fmt.Fprintf(&out, "| Independent patch review | %s | Separate review context |", c.PatchReview)
	if r != nil && !r.Expires.IsZero() {
		fmt.Fprintf(&out, "\n\nEvidence expires at %s.", r.Expires.UTC().Format(time.RFC3339Nano))
	}
	return out.String()
}
