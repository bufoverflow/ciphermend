// Package registry accepts a declarative algorithm catalog from a trusted
// signing key. The caller persists generation and digest before using the data.
package registry

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"regexp"
	"time"
)

const (
	MaxBytes = 1 << 20
	domain   = "ciphermend:registry:v1\n"
)

type Registry struct {
	stamp [32]byte
	Payload
	Digest string `json:"digest"`
}

type Payload struct {
	Generation uint64      `json:"generation"`
	Expires    time.Time   `json:"expires"`
	Algorithms []Algorithm `json:"algorithms"`
	Advisories []Advisory  `json:"advisories"`
}

type Algorithm struct {
	ID           string   `json:"id"`
	Classical    int      `json:"classical"`
	Quantum      int      `json:"quantum"`
	Replacements []string `json:"replacements"`
	Languages    []string `json:"languages"`
	Bytes        int64    `json:"bytes"`
	Family       string   `json:"family"`
}

type Advisory struct {
	ID        string `json:"id"`
	Algorithm string `json:"algorithm"`
	State     string `json:"state"`
	Priority  string `json:"priority"`
	Source    string `json:"source"`
	Deadline  string `json:"deadline"`
	Effect    string `json:"effect"`
}

type Envelope struct {
	Payload   Payload `json:"payload"`
	Signature []byte  `json:"signature"`
}

// SigningBytes returns the exact versioned message to sign with Ed25519.
// Use UTC expiry and serialize the envelope with encoding/json.
func (p Payload) SigningBytes() []byte {
	data, err := json.Marshal(p)
	if err != nil {
		return nil
	}
	return append([]byte(domain), data...)
}

var (
	errInvalid  = errors.New("invalid registry format or policy")
	errSource   = errors.New("registry must be a bounded regular file")
	errKey      = errors.New("invalid registry trust root")
	errUnsigned = errors.New("registry signature verification failed")
	errExpired  = errors.New("registry expired")

	algorithmID = regexp.MustCompile(`^[A-Z0-9][A-Z0-9._/-]{0,95}$`)
	token       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$`)
	sourceURL   = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(/[A-Za-z0-9/_~%:.,?&=+#@-]*)?$`)
	dnsName     = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?([.][a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
)

// Load reads only an operator-supplied local registry. Source links in the
// registry are display metadata and never trigger network requests.
func Load(path, publicKey string, now time.Time) (*Registry, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > MaxBytes {
		return nil, errSource
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, errSource
	}
	defer f.Close()
	current, err := f.Stat()
	if err != nil || !os.SameFile(info, current) {
		return nil, errSource
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, errSource
	}
	return Verify(data, publicKey, now)
}

func Verify(data []byte, publicKey string, now time.Time) (*Registry, error) {
	if len(data) == 0 || len(data) > MaxBytes {
		return nil, errInvalid
	}
	if len(publicKey) != base64.StdEncoding.EncodedLen(ed25519.PublicKeySize) {
		return nil, errKey
	}
	key, err := base64.StdEncoding.Strict().DecodeString(publicKey)
	if err != nil || len(key) != ed25519.PublicKeySize || bytes.Equal(key, make([]byte, ed25519.PublicKeySize)) {
		return nil, errKey
	}
	// Authenticate the compact payload before decoding any policy fields.
	var compact bytes.Buffer
	var wire struct {
		Payload   json.RawMessage `json:"payload"`
		Signature []byte          `json:"signature"`
	}
	if json.Compact(&compact, data) != nil || json.Unmarshal(compact.Bytes(), &wire) != nil {
		return nil, errInvalid
	}
	msg := append([]byte(domain), wire.Payload...)
	if len(wire.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, msg, wire.Signature) {
		return nil, errUnsigned
	}
	var p Payload
	if json.Unmarshal(wire.Payload, &p) != nil {
		return nil, errInvalid
	}
	// Require the exact v1 schema, including field order. This rejects duplicate
	// keys, unknown fields, aliases, omitted fields and ambiguous values.
	canonical, err := json.Marshal(Envelope{p, wire.Signature})
	if err != nil || !bytes.Equal(canonical, compact.Bytes()) || !p.valid() || now.IsZero() {
		return nil, errInvalid
	}
	if !p.Expires.After(now) {
		return nil, errExpired
	}
	sum := sha256.Sum256(msg)
	return &Registry{Payload: p, Digest: hex.EncodeToString(sum[:]), stamp: sum}, nil
}

func (p Payload) valid() bool {
	if p.Generation == 0 || p.Expires.Location() != time.UTC || len(p.Algorithms) == 0 ||
		len(p.Algorithms) > 1024 || len(p.Advisories) > 4096 {
		return false
	}
	ids := make(map[string]bool, len(p.Algorithms))
	for _, a := range p.Algorithms {
		if !algorithmID.MatchString(a.ID) || ids[a.ID] || !token.MatchString(a.Family) ||
			a.Classical < 0 || a.Classical > 3 || a.Quantum < 0 || a.Quantum > 3 ||
			a.Bytes < 0 || a.Bytes > 1<<30 || len(a.Replacements) > 64 || !languagesValid(a.Languages) {
			return false
		}
		ids[a.ID] = true
	}
	for _, a := range p.Algorithms {
		seen := map[string]bool{a.ID: true}
		for _, replacement := range a.Replacements {
			if !ids[replacement] || seen[replacement] {
				return false
			}
			seen[replacement] = true
		}
	}
	seen := make(map[string]bool, len(p.Advisories))
	for _, a := range p.Advisories {
		if !token.MatchString(a.ID) || seen[a.ID] || ids[a.ID] || !ids[a.Algorithm] || !validSource(a.Source) ||
			(a.State != "reported" && a.State != "confirmed" && a.State != "withdrawn") ||
			(a.Priority != "now" && a.Priority != "planned") || (a.Effect != "replace" && a.Effect != "review") {
			return false
		}
		if a.Deadline != "" {
			if date, err := time.Parse(time.DateOnly, a.Deadline); err != nil || date.Year() == 0 {
				return false
			}
		}
		seen[a.ID] = true
	}
	return true
}

func languagesValid(languages []string) bool {
	seen := map[string]bool{}
	for _, language := range languages {
		switch language {
		case "go", "javascript", "typescript", "python", "c", "cpp":
		default:
			return false
		}
		if seen[language] {
			return false
		}
		seen[language] = true
	}
	return true
}

func validSource(raw string) bool {
	if len(raw) > 2048 || !sourceURL.MatchString(raw) {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && len(u.Host) <= 253 && dnsName.MatchString(u.Host)
}

// Verified rejects a reconstructed or mutated registry. Only Verify and Load
// create the in-process stamp. The caller must also check expiry at use time.
func (r *Registry) Verified() bool {
	if r == nil {
		return false
	}
	sum := sha256.Sum256(r.SigningBytes())
	return sum == r.stamp && r.Digest == hex.EncodeToString(sum[:])
}
