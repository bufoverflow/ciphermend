package gates

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

type fixture struct {
	now time.Time
	pub string
	key ed25519.PrivateKey
	a   Attestation
}

func evidence(t *testing.T) fixture {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 23, 59, 59, 0, time.UTC)
	sub := Subject{Repository: 11, Base: strings.Repeat("a", 40), Key: strings.Repeat("b", 32),
		Files: strings.Repeat("c", 64), Profile: "go-linux-amd64-v1",
		Image: "go@sha256:" + strings.Repeat("d", 64), Policy: strings.Repeat("e", 64)}
	a := Attestation{Subject: sub, Issued: now.Add(-time.Hour), Expires: now.Add(time.Hour),
		Checks: Checks{"pass", "pass", "pass", "pass", "pass"}}
	return fixture{now, base64.StdEncoding.EncodeToString(pub), key, a}
}

func (f fixture) sign(a Attestation) Entry {
	return Entry{a, ed25519.Sign(f.key, a.SigningBytes())}
}

func bundle(t *testing.T, entries ...Entry) []byte {
	t.Helper()
	b, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBoundEvidence(t *testing.T) {
	f := evidence(t)
	other := f.a
	other.Subject.Repository++
	data := bundle(t, f.sign(other), f.sign(f.a))
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, data, "", " "); err != nil {
		t.Fatal(err)
	}
	r := Evaluate(f.a.Subject, f.pub, pretty.Bytes(), f.now)
	if !r.Passed(f.now) || r.Subject != f.a.Subject || r.Checks != f.a.Checks || !r.Issued.Equal(f.a.Issued) {
		t.Fatalf("valid independent evidence failed %+v", r)
	}
	if r.Passed(f.a.Expires) || r.Passed(f.a.Issued.Add(-time.Nanosecond)) || !r.Passed(f.a.Issued) {
		t.Fatal("current evidence window must be [issued, expires)")
	}
	if strings.Count(r.Markdown(), "| pass |") != 5 || !strings.Contains(r.Markdown(), f.a.Expires.Format(time.RFC3339)) {
		t.Fatal("incomplete evidence table")
	}
	var missing *Report
	if missing.Passed(f.now) || strings.Count(missing.Markdown(), "not-run") != 5 {
		t.Fatal("missing evidence was not held")
	}
	saved, err := json.Marshal(r)
	if err != nil || bytes.Contains(saved, []byte(f.pub)) || bytes.Contains(saved, []byte("signature")) {
		t.Fatal("report should only store evidence summary")
	}
	var restored Report
	if json.Unmarshal(saved, &restored) != nil || !restored.Passed(f.now) || restored.Passed(f.a.Expires) {
		t.Fatal("a stored report must retain expiration")
	}
}

func TestEachGateRequired(t *testing.T) {
	f := evidence(t)
	for label, set := range map[string]func(*Checks, string){
		"answer":       func(c *Checks, v string) { c.KnownAnswer = v },
		"negative":     func(c *Checks, v string) { c.Negative = v },
		"differential": func(c *Checks, v string) { c.Differential = v },
		"time":         func(c *Checks, v string) { c.ConstantTime = v },
		"review":       func(c *Checks, v string) { c.PatchReview = v },
	} {
		t.Run(label, func(t *testing.T) {
			for _, status := range []string{"fail", "not-run", "", "PASS", "| pass |\nsecret"} {
				a := f.a
				set(&a.Checks, status)
				r := Evaluate(a.Subject, f.pub, bundle(t, f.sign(a)), f.now)
				if r.Passed(f.now) || r.Reason == "" || strings.Contains(r.Markdown(), "secret") {
					t.Fatalf("invalid result accepted or exposed for %q", status)
				}
				if (status == "fail" || status == "not-run") && (r.Checks != a.Checks || strings.Count(r.Markdown(), "| "+status+" |") != 1) {
					t.Fatal("lost independent failure detail")
				}
			}
		})
	}
}

func TestEvidenceCannotBeReplayed(t *testing.T) {
	f := evidence(t)
	data := bundle(t, f.sign(f.a))
	for name, change := range map[string]func(*Subject){
		"repo":    func(s *Subject) { s.Repository++ },
		"base":    func(s *Subject) { s.Base = strings.Repeat("1", 40) },
		"repair":  func(s *Subject) { s.Key = strings.Repeat("2", 32) },
		"files":   func(s *Subject) { s.Files = strings.Repeat("3", 64) },
		"profile": func(s *Subject) { s.Profile = "js-linux-amd64-v1" },
		"image":   func(s *Subject) { s.Image = "go@sha256:" + strings.Repeat("4", 64) },
		"policy":  func(s *Subject) { s.Policy = strings.Repeat("5", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			s := f.a.Subject
			change(&s)
			if !s.valid() || Evaluate(s, f.pub, data, f.now).Passed(f.now) {
				t.Fatal("evidence transferred to another valid subject")
			}
		})
	}
}

func TestValidityWindow(t *testing.T) {
	f := evidence(t)
	for _, tc := range []struct {
		name       string
		start, end time.Duration
		accept     bool
	}{
		{"future", 1, time.Hour, false},
		{"expired", -time.Hour, 0, false},
		{"inverted", time.Hour, -time.Hour, false},
		{"just issued", 0, 1, true},
		{"longest", 0, maxLifetime, true},
		{"too long", 0, maxLifetime + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := f.a
			a.Issued, a.Expires = f.now.Add(tc.start), f.now.Add(tc.end)
			r := Evaluate(a.Subject, f.pub, bundle(t, f.sign(a)), f.now)
			if r.Passed(f.now) != tc.accept {
				t.Fatal("incorrect review window decision")
			}
		})
	}
}

func TestTamperingAndMalformedInputs(t *testing.T) {
	f := evidence(t)
	e := f.sign(f.a)
	data := bundle(t, e)
	changed := e
	changed.Attestation.Issued = f.now
	wrongDomain := e
	wrongDomain.Signature = ed25519.Sign(f.key, f.a.SigningBytes()[len(domain):])
	negative := f.a
	negative.Checks.PatchReview = "fail"
	replace := func(from, to string) []byte {
		return bytes.Replace(data, []byte(from), []byte(to), 1)
	}
	for name, b := range map[string][]byte{
		"empty":             nil,
		"oversize":          append(bytes.Repeat([]byte(" "), MaxBundleBytes), data...),
		"trailing":          append(bytes.Clone(data), []byte("[]")...),
		"truncated":         data[:len(data)-1],
		"unrecognized":      replace(`"known_answer"`, `"extra":1,"known_answer"`),
		"duplicate field":   replace(`"profile"`, `"profile":"x","profile"`),
		"case alias":        replace(`"expires"`, `"EXPIRES"`),
		"missing":           replace(`,"patch_review":"pass"`, ""),
		"tampered":          bundle(t, changed),
		"wrong domain":      bundle(t, wrongDomain),
		"duplicate subject": bundle(t, e, f.sign(negative)),
		"short signature":   bundle(t, Entry{f.a, []byte("not a signature")}),
	} {
		t.Run(name, func(t *testing.T) {
			r := Evaluate(f.a.Subject, f.pub, b, f.now)
			if r.Passed(f.now) || r.Reason == "" || strings.Count(r.Markdown(), "| not-run |") != 5 {
				t.Fatal("untrusted gate details accepted")
			}
		})
	}
	for _, key := range []string{"", evidence(t).pub, f.pub[:len(f.pub)-1], strings.Repeat("A", 44), base64.StdEncoding.EncodeToString(make([]byte, 32))} {
		if Evaluate(f.a.Subject, key, data, f.now).Passed(f.now) {
			t.Fatal("accepted invalid or untrusted signer")
		}
	}
}

func TestEntryBound(t *testing.T) {
	f := evidence(t)
	var entries []Entry
	for i := range maxEntries + 1 {
		a := f.a
		a.Subject.Repository += int64(i)
		entries = append(entries, f.sign(a))
	}
	if !Evaluate(f.a.Subject, f.pub, bundle(t, entries[:maxEntries]...), f.now).Passed(f.now) ||
		Evaluate(f.a.Subject, f.pub, bundle(t, entries...), f.now).Passed(f.now) {
		t.Fatal("entry limit was not enforced")
	}
}
