package disclosure

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

type input struct {
	source, mirror  int64
	name            string
	number          int
	base, head, key string
}

func fixture() input {
	return input{534221, 973153, "acme-inc/Sensitive_project.v2", 83519, strings.Repeat("ab", 20), strings.Repeat("cd", 20), strings.Repeat("ef", 16)}
}

func (in input) prepare() (Packet, error) {
	return Prepare(in.source, in.mirror, in.name, in.number, in.base, in.head, in.key)
}

func TestPrivateDraftAndRedaction(t *testing.T) {
	in := fixture()
	p, err := in.prepare()
	if err != nil {
		t.Fatal(err)
	}
	d := p.Advisory
	if d.Ecosystem != "other" || d.Severity != "" || d.Affected != "" || d.Fixed != "" || d.Package != "" || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(d.Key) {
		t.Fatal("draft invented facts or returned invalid identity")
	}
	if d.Summary == "" || len(d.Summary) > 256 || strings.ContainsAny(d.Summary, "\r\n") || len(d.Description) > 32<<10 {
		t.Fatal("draft violates the publication format")
	}
	for _, expected := range []string{"https://github.com/" + in.name + "/pull/83519", in.base, in.head, "independent confirmation", "Only a maintainer"} {
		if !strings.Contains(d.Description, expected) {
			t.Fatal("missing private review context")
		}
	}
	if strings.Contains(d.Description, in.key) || !strings.Contains(p.Upstream, "human review") || !strings.Contains(p.Upstream, "private channel") {
		t.Fatal("unreviewed or unredacted draft")
	}
	for _, private := range []string{"acme", "Sensitive", "534221", "973153", "83519", in.name, in.key, in.head, in.base, d.Key, "github.com", "https://", "@"} {
		if strings.Contains(p.Upstream, private) || strings.Contains(d.Summary, private) {
			t.Fatal("private context in upstream text or summary")
		}
	}
	raw, err := json.Marshal(p)
	var decoded Packet
	if err != nil || json.Unmarshal(raw, &decoded) != nil || p != decoded {
		t.Fatal("packet cannot be safely persisted")
	}
}

func TestPrivateReferenceIdentity(t *testing.T) {
	in := fixture()
	first, err := in.prepare()
	next, err2 := in.prepare()
	if err != nil || err2 != nil || first != next {
		t.Fatal("replay changed a draft")
	}
	keys := map[string]bool{first.Advisory.Key: true}
	for _, mutate := range []func(*input){
		func(i *input) { i.source++ },
		func(i *input) { i.mirror++ },
		func(i *input) { i.name = "acme-inc/second" },
		func(i *input) { i.number++ },
		func(i *input) { i.base = strings.Repeat("0", 40) },
		func(i *input) { i.head = strings.Repeat("1", 40) },
		func(i *input) { i.key = strings.Repeat("0", 32) },
	} {
		other := in
		mutate(&other)
		got, err := other.prepare()
		if err != nil || keys[got.Advisory.Key] || got.Upstream != first.Upstream {
			t.Error("input did not change identity or leaked into redacted report")
		}
		keys[got.Advisory.Key] = true
	}
}

func TestRejectInvalidReferences(t *testing.T) {
	reject := func(i input) {
		t.Helper()
		p, err := i.prepare()
		if err != errInvalid || p != (Packet{}) {
			t.Fatal("unsafe input must fail with a constant error and no partial output")
		}
	}
	for _, name := range []string{"", "a", "owner/", "/repo", "../private", "acme/..", "acme/private.git", "acme/private.GIT", "acme/private.", "a/b/c", "a/../b", "a/a..b", "-a/b", "a-/b", "a--b/c", "a/.hidden", "a/b\\evil", "https://example.invalid/o/r", "a/b%2fc", "a/b?x", "a/b#x", "a/b@evil", "a/b]\n(https://example.invalid)", "a/b\x00", "a/\u202eprivate", "a/b<!-- ciphermend: -->", strings.Repeat("a", 40) + "/b", "a/" + strings.Repeat("b", 101)} {
		i := fixture()
		i.name = name
		reject(i)
	}
	for _, mutate := range []func(*input){
		func(i *input) { i.source = 0 }, func(i *input) { i.mirror = -1 }, func(i *input) { i.source = i.mirror },
		func(i *input) { i.number = 0 }, func(i *input) { i.number = -1 },
		func(i *input) { i.base = i.base[:39] }, func(i *input) { i.base = strings.ToUpper(i.base) },
		func(i *input) { i.head += "\n" }, func(i *input) { i.head = strings.Repeat("g", 40) },
		func(i *input) { i.key = i.head }, func(i *input) { i.key = strings.ToUpper(i.key) }, func(i *input) { i.key = "" },
	} {
		i := fixture()
		mutate(&i)
		reject(i)
	}
}
