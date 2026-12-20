package inventory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const manifest = "module example.org/demo\n\ngo 1.25.0\n\nrequire (\n\tgolang.org/x/crypto   v0.31.0 // preserve v0.31.0\n)\n"
const advisory = `{"id":"GO-TEST-01","aliases":["CVE-TEST-02"],"affected":[{"package":{"ecosystem":"Go","name":"golang.org/x/crypto"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.35.0"}]}]}]}`

var catalog = []byte("[" + advisory + "]")

func TestManifestUpgrade(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", manifest)
	r := scan(t, root, Options{Catalog: catalog})
	if len(r.Findings) != 1 {
		t.Fatal(r)
	}
	f := r.Findings[0]
	if f.Resolved || !f.Substantiated || f.Fixed != "v0.35.0" || !strings.Contains(f.Evidence, "minimum") {
		t.Fatal(f)
	}
	out, err := Upgrade(root, f)
	if err != nil || len(out) != 1 || string(out["go.mod"]) != strings.Replace(manifest, "v0.31.0", "v0.35.0", 1) {
		t.Fatal(err, string(out["go.mod"]))
	}
	original, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil || string(original) != manifest {
		t.Fatal("proposal mutated checkout")
	}
	forged := f
	forged.Fixed = "v0.36.0"
	if _, err := Upgrade(root, forged); err == nil {
		t.Fatal("changed finding accepted")
	}
	var replay Finding
	encoded, _ := json.Marshal(f)
	if err := json.Unmarshal(encoded, &replay); err != nil {
		t.Fatal(err)
	}
	if _, err := Upgrade(root, replay); err == nil {
		t.Fatal("unverified report accepted")
	}
	write(t, root, "go.mod", manifest+"\n")
	if _, err := Upgrade(root, f); err == nil {
		t.Fatal("stale manifest accepted")
	}
}

func TestConservativeRepairs(t *testing.T) {
	for _, tc := range []struct {
		name, mod, record, extra string
		matches                  int
	}{
		{"indirect", strings.Replace(manifest, "preserve v0.31.0", "indirect", 1), advisory, "", 1},
		{"workspace", manifest, advisory, "go.work", 1},
		{"vendor", manifest, advisory, "vendor/modules.txt", 1},
		{"exclude", manifest + "exclude golang.org/x/crypto v0.35.0\n", advisory, "", 1},
		{"replace", manifest + "replace golang.org/x/crypto => ../fork\n", advisory, "", 0},
		{"wrong ecosystem", manifest, strings.Replace(advisory, `"Go"`, `"npm"`, 1), "", 0},
		{"wrong package", manifest, strings.Replace(advisory, "x/crypto", "x/crypto-fork", 1), "", 0},
		{"unknown", manifest, strings.Replace(advisory, "SEMVER", "GIT", 1), "", 0},
		{"ambiguous", manifest, strings.Replace(advisory, `"fixed":`, `"introduced":"0","fixed":`, 1), "", 0},
		{"fixed boundary", strings.Replace(manifest, "v0.31.0", "v0.35.0", 1), advisory, "", 0},
		{"withdrawn", manifest, strings.Replace(advisory, `"id"`, `"withdrawn":"2026-01-01T00:00:00Z","id"`, 1), "", 0},
		{"unfixed", manifest, strings.Replace(advisory, `,{"fixed":"0.35.0"}`, "", 1), "", 1},
		{"prerelease", manifest, strings.Replace(advisory, "0.35.0", "0.35.0-rc.1", 1), "", 1},
		{"major", manifest, strings.Replace(advisory, "0.35.0", "1.0.0", 1), "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "go.mod", tc.mod)
			if tc.extra != "" {
				write(t, root, tc.extra, "")
			}
			r := scan(t, root, Options{Catalog: []byte("[" + tc.record + "]")})
			if len(r.Findings) != tc.matches {
				t.Fatal(r)
			}
			for _, f := range r.Findings {
				if f.Fixed != "" {
					t.Fatal(f)
				}
				if _, err := Upgrade(root, f); err == nil {
					t.Fatal("unsafe upgrade")
				}
			}
		})
	}
}

func TestDisjointRangesAndCandidateCheck(t *testing.T) {
	root := t.TempDir()
	write(t, root, "go.mod", manifest)
	first := strings.Replace(advisory, `"introduced":"0"`, `"introduced":"0"},{"fixed":"0.30.0"},{"introduced":"0.31.0"`, 1)
	r := scan(t, root, Options{Catalog: []byte("[" + first + "]")})
	if len(r.Findings) != 1 || r.Findings[0].Fixed != "v0.35.0" {
		t.Fatal(r)
	}
	second := strings.NewReplacer("GO-TEST-01", "GO-TEST-02", `"introduced":"0"`, `"introduced":"0.35.0"`, "0.35.0", "0.36.0").Replace(advisory)
	r = scan(t, root, Options{Catalog: []byte("[" + first + "," + second + "]")})
	if len(r.Findings) != 1 || r.Findings[0].Fixed != "" {
		t.Fatal(r)
	}
}
