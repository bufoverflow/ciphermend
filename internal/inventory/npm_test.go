package inventory

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	npmTestAdvisory  = `{"id":"GHSA-xwcq-pm8m-c4vf","aliases":["CVE-2023-46233"],"affected":[{"package":{"ecosystem":"npm","name":"crypto-js"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.2.0"}]}]}]}`
	currentIntegrity = "sha512-o2JlM7ydqd3Qk9CA0L4NL6mTzU2sdx96a+oOfPu8Mkl/PK51vSyoi8/rQ8NknZtk44vq15lmhAj9CIAGwgeWKw=="
	targetIntegrity  = "sha512-KALDyEYgpY+Rlob/iriUtjV6d5Eq+Y191A5g4UqLAi8CyGP9N1+FdVbkc1SxKc2r4YAYqG8JzO2KGL+AizD70Q=="
)

func npmFixture(pkg, req string, legacy bool) (manifest, lock, catalog string) {
	deps := fmt.Sprintf(`{"dependencies": {%q: %q}}`, pkg, req)
	manifest = strings.Replace(deps, "{", `{"description":"4.1.1 is unrelated","scripts":{"test":"node --test"},`, 1) + "\n"
	old := fmt.Sprintf(`{"version" : "4.1.1", "resolved" : %q, "integrity" : %q}`, npmTarball(pkg, "4.1.1"), currentIntegrity)
	lock = fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":%s,"node_modules/%s":%s}}`, deps, pkg, old) + "\n"
	if legacy {
		lock = strings.Replace(lock, `"lockfileVersion":3`, fmt.Sprintf(`"lockfileVersion":2,"dependencies":{%q:%s}`, pkg, old), 1)
	}
	catalog = fmt.Sprintf(`[{"name":%q,"version":"4.2.0","dist":{"tarball":%q,"integrity":%q},"dependencies":{}}]`, pkg, npmTarball(pkg, "4.2.0"), targetIntegrity)
	return
}

func TestNPMUpgrade(t *testing.T) {
	for _, tc := range []struct {
		pkg, req string
		legacy   bool
	}{
		{"crypto-js", "4.1.1", false}, {"crypto-js", "4.1.1", true}, {"@noble/hashes", "^4.1.0", false},
	} {
		t.Run(fmt.Sprint(tc.pkg, tc.req, tc.legacy), func(t *testing.T) {
			manifest, lock, registry := npmFixture(tc.pkg, tc.req, tc.legacy)
			root := t.TempDir()
			write(t, root, "package.json", manifest)
			write(t, root, "package-lock.json", lock)
			adv := strings.ReplaceAll(npmTestAdvisory, "crypto-js", tc.pkg)
			alias := strings.Replace(adv, "GHSA-xwcq-pm8m-c4vf", "TEST-ALIAS-001", 1)
			opts := Options{Catalog: []byte("[" + adv + "," + alias + "]"), NPMCatalog: []byte(registry)}
			r := scan(t, root, opts)
			if len(r.Dependencies) != 1 || len(r.Findings) != 1 || !r.Dependencies[0].Direct {
				t.Fatal(r)
			}
			f := r.Findings[0]
			if f.RuleID != "osv-npm-crypto" || f.Current != "4.1.1" || f.Fixed != "4.2.0" || !f.Resolved || !f.Substantiated ||
				len(f.Sources) != 2 || f.Path != "package-lock.json" || f.LockSHA256 != digest([]byte(lock)) || f.ManifestSHA256 != digest([]byte(manifest)) || f.RegistrySHA256 == "" {
				t.Fatal(f, r.Gaps)
			}
			changes, err := Upgrade(root, f)
			if err != nil || len(changes) != 2 {
				t.Fatal(err, changes)
			}
			expectedManifest := strings.Replace(manifest, `: "4.1.1"`, `: "4.2.0"`, 1)
			expectedLock := strings.NewReplacer("4.1.1", "4.2.0", currentIntegrity, targetIntegrity).Replace(lock)
			if string(changes["package.json"]) != expectedManifest || string(changes["package-lock.json"]) != expectedLock {
				t.Fatalf("unexpected edit %q", changes)
			}
			if CheckTarget(t.Context(), opts, tc.pkg, "4.1.1") == nil || CheckTarget(t.Context(), opts, tc.pkg, "4.2.0") != nil {
				t.Fatal("catalog applicability mismatch")
			}
			got, err := os.ReadFile(filepath.Join(root, "package-lock.json"))
			if err != nil || string(got) != lock {
				t.Fatal("checkout changed")
			}
			for _, name := range []string{"package.json", "package-lock.json"} {
				original, _ := os.ReadFile(filepath.Join(root, name))
				write(t, root, name, string(original)+" ")
				if _, err := Upgrade(root, f); err == nil {
					t.Fatal("stale edit accepted", name)
				}
				write(t, root, name, string(original))
			}
			f.Fixed = "4.3.0"
			if _, err := Upgrade(root, f); err == nil {
				t.Fatal("accepted modified evidence")
			}
			for name, data := range changes {
				write(t, root, name, string(data))
			}
			if updated := scan(t, root, opts); len(updated.Findings) != 0 || updated.Dependencies[0].Version != "4.2.0" {
				t.Fatal(updated)
			}
		})
	}
}

func TestNPMInventoryOnly(t *testing.T) {
	manifest, lock, registry := npmFixture("crypto-js", "4.1.1", false)
	opts := Options{Catalog: []byte("[" + npmTestAdvisory + "]")}
	for _, tc := range []struct{ name, manifest, lock, registry, extra string }{
		{"missing metadata", manifest, lock, "", ""},
		{"wrong version", strings.ReplaceAll(manifest, "4.1.1", "4.0.1"), lock, registry, ""},
		{"duplicate key", strings.Replace(manifest, `"dependencies":`, `"\u0064ependencies":{},"dependencies":`, 1), lock, registry, ""},
		{"changed graph", manifest, lock, strings.Replace(registry, `"dependencies":{}`, `"dependencies":{"other":"^1.2.0"}`, 1), ""},
		{"lifecycle script", manifest, lock, strings.Replace(registry, `"dependencies":{}`, `"scripts":{"postinstall":"exit 1"}`, 1), ""},
		{"stale integrity", manifest, strings.Replace(lock, currentIntegrity, "sha1-x", 1), registry, ""},
		{"shrinkwrap", manifest, lock, registry, "npm-shrinkwrap.json"},
		{"custom registry", manifest, lock, registry, ".npmrc"},
		{"overrides", strings.Replace(manifest, "{", `{"overrides":{},`, 1), lock, registry, ""},
		{"out of range", strings.ReplaceAll(manifest, "4.1.1", "~4.1.1"), strings.Replace(lock, `: "4.1.1"`, `: "~4.1.1"`, 1), registry, ""},
		{"no manifest", "", lock, registry, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if tc.manifest != "" {
				write(t, root, "package.json", tc.manifest)
			}
			write(t, root, "package-lock.json", tc.lock)
			if tc.extra != "" {
				write(t, root, tc.extra, "{}")
			}
			opt := opts
			if tc.registry != "" {
				opt.NPMCatalog = []byte(tc.registry)
			}
			r := scan(t, root, opt)
			if len(r.Findings) != 1 || r.Findings[0].Fixed != "" {
				t.Fatal(r)
			}
			if _, err := Upgrade(root, r.Findings[0]); err == nil {
				t.Fatal("unexpected proposal")
			}
		})
	}
}

func TestNPMManifestWithoutResolution(t *testing.T) {
	for _, mode := range []string{"missing", "excluded", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "package.json", `{"dependencies":{"crypto-js":"4.1.1","@org/private":"1.2.3"},
				"devDependencies":{"jose":"^5.0.0","jws":"git+https://example.org/private"}}`)
			if mode != "missing" {
				write(t, root, "package-lock.json", "{}")
			}
			client := &http.Client{Transport: transport(func(*http.Request) (*http.Response, error) {
				t.Fatal("unresolved package sent to OSV")
				return nil, nil
			})}
			opts := Options{Client: client, OSVURL: "https://osv.example", Include: func(name string) bool {
				return mode != "excluded" || name != "package-lock.json"
			}}
			r := scan(t, root, opts)
			if len(r.Dependencies) != 3 || len(r.Findings) != 0 {
				t.Fatal(r)
			}
			for i, d := range r.Dependencies {
				if !d.Direct || d.Resolved || d.Version != "" || d.Path != "package.json" ||
					d.Name != []string{"crypto-js", "jose", "jws"}[i] || d.Requirement != []string{"4.1.1", "^5.0.0", ""}[i] {
					t.Fatal(d)
				}
			}
		})
	}
}

func TestNPMTransitiveAndPrivatePackages(t *testing.T) {
	root := t.TempDir()
	manifest, lock, registry := npmFixture("crypto-js", "4.1.1", false)
	lock = strings.Replace(lock, `"node_modules/crypto-js":`, `"node_modules/@org/private":{"version":"1.2.0"},"node_modules/@org/private/node_modules/crypto-js":{"version":"4.0.0"},"node_modules/crypto-js":`, 1)
	write(t, root, "package.json", manifest)
	write(t, root, "package-lock.json", lock)
	client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		if req.Method == "GET" {
			return response(200, npmTestAdvisory)
		}
		body, err := io.ReadAll(req.Body)
		if err != nil || bytes.Contains(body, []byte("private")) {
			t.Fatal("private package disclosure")
		}
		var payload struct{ Queries []query }
		if json.Unmarshal(body, &payload) != nil || len(payload.Queries) != 2 {
			t.Fatal(string(body))
		}
		for _, q := range payload.Queries {
			if q.Package.Ecosystem != "npm" || q.Package.Name != "crypto-js" {
				t.Fatal(q)
			}
		}
		return response(200, `{"results":[{"vulns":[{"id":"GHSA-xwcq-pm8m-c4vf"}]},{"vulns":[{"id":"GHSA-xwcq-pm8m-c4vf"}]}]}`)
	})}
	r := scan(t, root, Options{OSVURL: "https://osv.example", Client: client, NPMCatalog: []byte(registry)})
	if len(r.Findings) != 2 || len(r.Dependencies) != 3 || r.Findings[0].ID == r.Findings[1].ID || r.Dependencies[1].Direct || !r.Dependencies[2].Direct {
		t.Fatal(r)
	}
	for _, f := range r.Findings {
		if f.Fixed != "" {
			t.Fatal("ambiguous resolution accepted")
		}
	}
}

func TestNPMCatalog(t *testing.T) {
	_, _, catalog := npmFixture("@noble/hashes", "4.1.1", false)
	client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" || req.URL.Scheme != "https" || req.URL.Host != "registry.npmjs.org" || req.URL.Path != "/@noble/hashes/4.2.0" || req.Header.Get("Authorization") != "" {
			t.Fatal(req)
		}
		return response(200, catalog[1:len(catalog)-1])
	})}
	if _, err := FetchNPMCatalog(t.Context(), client, []string{"@noble/hashes@4.2.0"}); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"@org/private@1.0.0", "node-forge@latest", "no-version", "node-forge@1.0.0/../foo"} {
		if _, err := FetchNPMCatalog(t.Context(), client, []string{target}); err == nil {
			t.Fatal("accepted", target)
		}
	}
	for _, bad := range []string{
		strings.Replace(catalog, targetIntegrity, "sha512-not-real", 1),
		strings.Replace(catalog, publicRegistry, "https://malicious.invalid/", 1),
		strings.Replace(catalog, `"name":`, `"name":"crypto-js","name":`, 1),
		strings.Replace(catalog, "4.2.0", "v4.2.0", 1),
		catalog[:len(catalog)-1] + "," + catalog[1:],
	} {
		if _, err := npmCatalog([]byte(bad)); err == nil {
			t.Fatal("accepted invalid catalog")
		}
	}
}

func TestNPMSelectionGuards(t *testing.T) {
	manifest, lock, registry := npmFixture("crypto-js", "4.1.1", false)
	adv := "[" + npmTestAdvisory + "]"
	for _, tc := range []struct {
		name, source, manifest, lock, registry string
		hidden, symlink                        bool
	}{
		{"duplicates in lock", adv, manifest, strings.Replace(lock, `"version" :`, `"version":"4.1.1","version" :`, 1), registry, false, false},
		{"excluded manifest", adv, manifest, lock, registry, true, false},
		{"symlink manifest", adv, manifest, lock, registry, false, true},
		{"existing graph consumers", adv, manifest, strings.Replace(lock, `"node_modules/crypto-js":`, `"node_modules/other":{"version":"1.0.0","dependencies":{"crypto-js":"~4.1.0"}},"node_modules/crypto-js":`, 1), registry, false, false},
		{"different ecosystem", strings.Replace(adv, `"npm"`, `"Go"`, 1), manifest, lock, registry, false, false},
		{"withdrawn", strings.Replace(adv, `"id":`, `"withdrawn":"2025-01-01T00:00:00Z","id":`, 1), manifest, lock, registry, false, false},
		{"ambiguous source", adv, manifest, strings.Replace(lock, publicRegistry, "https://custom.invalid/", 1), registry, false, false},
		{"baseline integrity mismatch", adv, manifest, lock, registry[:len(registry)-1] + "," + strings.ReplaceAll(registry[1:], "4.2.0", "4.1.1"), false, false},
		{"incompatible major", strings.Replace(adv, "4.2.0", "5.0.0", 1), manifest, lock, strings.ReplaceAll(registry, "4.2.0", "5.0.0"), false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			write(t, root, "package-lock.json", tc.lock)
			if tc.symlink {
				write(t, root, "another", tc.manifest)
				if err := os.Symlink("another", filepath.Join(root, "package.json")); err != nil {
					t.Fatal(err)
				}
			} else {
				write(t, root, "package.json", tc.manifest)
			}
			r := scan(t, root, Options{Include: func(name string) bool { return !(tc.hidden && name == "package.json") }, Catalog: []byte(tc.source), NPMCatalog: []byte(tc.registry)})
			for _, f := range r.Findings {
				if f.Fixed != "" {
					t.Fatal("invalid upgrade offered", f)
				}
			}
		})
	}
}

func TestNPMTargetQuery(t *testing.T) {
	client := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
		var payload struct{ Queries []query }
		if json.NewDecoder(req.Body).Decode(&payload) != nil || len(payload.Queries) != 1 {
			t.Fatal("invalid query")
		}
		q := payload.Queries[0]
		if q.Package.Name != "crypto-js" || q.Package.Ecosystem != "npm" || q.Version != "4.2.0" {
			t.Fatal(q)
		}
		return response(200, `{"results":[{}]}`)
	})}
	opts := Options{OSVURL: "https://osv.example", Client: client}
	if err := CheckTarget(t.Context(), opts, "crypto-js", "4.2.0"); err != nil {
		t.Fatal(err)
	}
	if err := CheckTarget(t.Context(), opts, "crypto-js", "v4.2.0"); err == nil {
		t.Fatal("accepted invalid npm version")
	}
}
