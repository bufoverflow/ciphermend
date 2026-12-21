package inventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/registry"
)

var decisionNow = time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)

func decisionPayload() registry.Payload {
	return registry.Payload{
		Generation: 1, Expires: decisionNow.Add(24 * time.Hour),
		Algorithms: []registry.Algorithm{
			{ID: "SHA-256", Family: "sha2", Classical: 2, Quantum: 2, Bytes: 32, Replacements: []string{"SHA-512", "SHA-384"}},
			{ID: "SHA-512", Family: "sha2", Classical: 3, Quantum: 2, Bytes: 64, Languages: []string{"go", "javascript", "cpp"}},
			{ID: "SHA-384", Family: "sha2", Classical: 2, Quantum: 2, Bytes: 48, Languages: []string{"go"}},
		},
		Advisories: []registry.Advisory{{ID: "TEST-1", Algorithm: "SHA-256", State: "confirmed", Priority: "planned",
			Source: "https://example.org/test", Deadline: "2026-12-25", Effect: "replace"}},
	}
}

func decisionRegistry(t *testing.T, p registry.Payload) *registry.Registry {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(registry.Envelope{Payload: p, Signature: ed25519.Sign(priv, p.SigningBytes())})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Verify(b, base64.StdEncoding.EncodeToString(pub), decisionNow)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func TestPolicyTargetsOnlyMatchingUses(t *testing.T) {
	root := t.TempDir()
	const src = `package demo
import digest "crypto/sha256"
import "crypto/sha512"
func compute(in []byte) { digest.Sum256(in); sha512.Sum512(in) }
`
	write(t, root, "app.go", src)
	write(t, root, "skip.go", src)
	opts := Options{Include: func(name string) bool { return name != "skip.go" }}
	r := scan(t, root, opts)
	p := decisionPayload()
	reg := decisionRegistry(t, p)
	if err := r.ApplyRegistry(reg, decisionNow, 0); err != nil {
		t.Fatal(err)
	}
	if len(r.Decisions) != 1 || r.Registry.Digest != reg.Digest || r.Registry.Generation != p.Generation {
		t.Fatal("registry did not target precisely one occurrence")
	}
	d := r.Decisions[0]
	if !d.Verified() || d.Path != "app.go" || d.Occurrence != r.Uses[0].ID || d.Action != "replace" || d.Replacement != "SHA-512" ||
		d.ReplacementBytes != 64 || d.Source != p.Advisories[0].Source || !d.ContextRequired || !strings.Contains(d.Reason, "Confirm the security context") {
		t.Fatalf("incorrect decision %+v", d)
	}
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var copy Decision
	if json.Unmarshal(raw, &copy) != nil || copy.Verified() {
		t.Fatal("public data retained live policy binding")
	}
	copy = d
	copy.Path = "skip.go"
	if copy.Verified() {
		t.Fatal("mutation retained policy binding")
	}
	write(t, root, "app.go", "\n\n"+src)
	shifted := scan(t, root, opts)
	if err := shifted.ApplyRegistry(reg, decisionNow, 0); err != nil || len(shifted.Decisions) != 1 || shifted.Decisions[0].ID != d.ID {
		t.Fatal("line movement changed decision identity")
	}
	p.Advisories[0].State = "withdrawn"
	if err := r.ApplyRegistry(decisionRegistry(t, p), decisionNow, 0); err != nil || len(r.Decisions) != 0 {
		t.Fatal("withdrawal retained earlier result")
	}
}

func TestPolicySelection(t *testing.T) {
	for _, tc := range []struct {
		name, action, replacement, rejected string
		limit                               int64
		edit                                func(*registry.Payload, *Use)
	}{
		{"ordered", "replace", "SHA-512", "", 0, nil},
		{"exact limit", "replace", "SHA-512", "", 64, nil},
		{"cost", "replace", "SHA-384", "byte limit", 48, nil},
		{"conflicting bounds", "design", "", "byte limit", 47, nil},
		{"missing size", "replace", "SHA-384", "unknown size", 64, func(p *registry.Payload, _ *Use) { p.Algorithms[1].Bytes = 0 }},
		{"classical", "replace", "SHA-384", "classical", 0, func(p *registry.Payload, _ *Use) { p.Algorithms[1].Classical = 1 }},
		{"quantum", "replace", "SHA-384", "quantum", 0, func(p *registry.Payload, _ *Use) { p.Algorithms[1].Quantum = 1 }},
		{"unapproved", "replace", "SHA-384", "approved", 0, func(p *registry.Payload, _ *Use) { p.Algorithms[1].Languages = nil }},
		{"no language", "design", "", "language", 0, func(_ *registry.Payload, u *Use) { u.Language = "Rust" }},
		{"cpp", "replace", "SHA-512", "", 0, func(_ *registry.Payload, u *Use) { u.Language = "C/C++"; u.Path = "lib.cc" }},
		{"ambiguous header", "design", "", "language", 0, func(_ *registry.Payload, u *Use) { u.Language = "C/C++"; u.Path = "lib.h" }},
		{"reported", "review", "", "", 0, func(p *registry.Payload, _ *Use) { p.Advisories[0].State = "reported" }},
		{"review only", "review", "", "", 0, func(p *registry.Payload, _ *Use) { p.Advisories[0].Effect = "review" }},
		{"protocol", "design", "", "", 0, func(_ *registry.Payload, u *Use) { u.Purpose = "transport security" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := decisionPayload()
			u := Use{Path: "app.go", Language: "Go", Algorithm: "SHA-256", Purpose: "signature"}
			if tc.edit != nil {
				tc.edit(&p, &u)
			}
			r := Report{Uses: []Use{u}}
			if err := r.identify(); err != nil {
				t.Fatal(err)
			}
			if err := r.ApplyRegistry(decisionRegistry(t, p), decisionNow, tc.limit); err != nil || len(r.Decisions) != 1 {
				t.Fatal("missing decision", err)
			}
			d := r.Decisions[0]
			if !d.Verified() || d.Action != tc.action || d.Replacement != tc.replacement || !strings.Contains(strings.Join(d.Rejected, " "), tc.rejected) {
				t.Fatalf("wrong decision %+v", d)
			}
		})
	}
}

func TestPolicyReplacementAdvisory(t *testing.T) {
	for _, state := range []string{"reported", "confirmed", "withdrawn"} {
		p := decisionPayload()
		a := p.Advisories[0]
		a.ID, a.Algorithm, a.State = "TEST-2", "SHA-512", state
		p.Advisories = append(p.Advisories, a)
		r := Report{Uses: []Use{{ID: "one", Path: "app.go", Language: "Go", Algorithm: "SHA-256"}}}
		if err := r.ApplyRegistry(decisionRegistry(t, p), decisionNow, 0); err != nil {
			t.Fatal(err)
		}
		if len(r.Decisions) != 1 || (r.Decisions[0].Replacement == "SHA-512") != (state == "withdrawn") {
			t.Fatal("incorrect filtering for", state)
		}
	}
}

func TestPolicyOrdering(t *testing.T) {
	p := decisionPayload()
	for _, tc := range []struct{ id, priority, deadline string }{
		{"urgent", "now", ""}, {"earlier", "planned", "2026-12-24"}, {"due", "planned", "2026-12-21"}, {"last", "planned", ""},
	} {
		a := p.Advisories[0]
		a.ID, a.Priority, a.Deadline = tc.id, tc.priority, tc.deadline
		p.Advisories = append(p.Advisories, a)
	}
	reg := decisionRegistry(t, p)
	r := Report{Uses: []Use{{ID: "two", Path: "b.go", Language: "Go", Algorithm: "SHA-256"}, {ID: "one", Path: "a.go", Language: "Go", Algorithm: "SHA-256"}}}
	// Deadline promotion uses the UTC date even if the local date is earlier.
	if err := r.ApplyRegistry(reg, decisionNow.In(time.FixedZone("offset", -8*3600)), 0); err != nil {
		t.Fatal(err)
	}
	if len(r.Decisions) != 10 || r.Decisions[0].Priority != "now" {
		t.Fatal("incorrect deadline promotion")
	}
	for i, a := range []string{"due", "urgent", "earlier", "TEST-1", "last"} {
		x, y := r.Decisions[2*i], r.Decisions[2*i+1]
		if x.Advisory != a || y.Advisory != a || x.ID >= y.ID {
			t.Fatal("unstable urgency, deadline or identifier ordering")
		}
	}
	before, _ := json.Marshal(r.Decisions)
	slices.Reverse(r.Uses)
	if err := r.ApplyRegistry(reg, decisionNow, 0); err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(r.Decisions)
	if !bytes.Equal(before, after) {
		t.Fatal("source iteration order changed the plan")
	}
}

func TestPolicyRejectsAmbiguousOrStale(t *testing.T) {
	reg := decisionRegistry(t, decisionPayload())
	u := Use{ID: "one", Path: "app.go", Language: "Go", Algorithm: "SHA-256"}
	for _, tc := range []string{"expired", "cap", "mutation", "duplicate", "missing", "fanout"} {
		t.Run(tc, func(t *testing.T) {
			r := Report{Uses: []Use{u}}
			invalid := *reg
			now, cap := decisionNow, int64(0)
			if err := r.ApplyRegistry(reg, now, cap); err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "expired":
				now = reg.Expires
			case "cap":
				cap = -1
			case "mutation":
				invalid.Generation++
			case "duplicate":
				r.Uses = append(r.Uses, u)
			case "missing":
				r.Uses[0].ID = ""
			case "fanout":
				p := decisionPayload()
				for i := range 12 {
					a := p.Advisories[0]
					a.ID = strings.Repeat("A", i+1)
					p.Advisories = append(p.Advisories, a)
				}
				invalid = *decisionRegistry(t, p)
				r.Uses = slices.Repeat([]Use{u}, 1000)
				if err := r.identify(); err != nil {
					t.Fatal(err)
				}
			}
			if err := r.ApplyRegistry(&invalid, now, cap); err == nil || r.Registry != nil || len(r.Decisions) != 0 {
				t.Fatal("stale or partial plan exposed")
			}
		})
	}
}
