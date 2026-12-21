package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLibraryUpgradeConfig(t *testing.T) {
	const base = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\n"
	def, err := Parse([]byte(base))
	if err != nil || def.LibraryUpgrades != "auto" || def.MaxReplacementBytes != 0 {
		t.Fatal("wrong default policy", err)
	}
	for _, mode := range []string{"auto", "always", "never"} {
		c, err := Parse([]byte(base + "library-upgrades: " + mode + "\nmax-replacement-bytes: 128\n"))
		if err != nil || c.LibraryUpgrades != mode || c.MaxReplacementBytes != 128 {
			t.Fatal(mode, err)
		}
	}
	for _, invalid := range []string{"library-upgrades: true", "library-upgrades: []", "library-upgrades: Always", "library-upgrades: null", "max-replacement-bytes: -1", "max-replacement-bytes: 1.2", "max-replacement-bytes: '1'", "max-replacement-bytes: 9223372036854775808"} {
		if _, err := Parse([]byte(base + invalid)); err == nil {
			t.Errorf("accepted %s", invalid)
		}
	}
	b, err := os.ReadFile("../../docs/schemas/ciphermend.schema.json")
	var schema struct {
		Properties map[string]struct{ Default any }
	}
	if err != nil || json.Unmarshal(b, &schema) != nil || schema.Properties["library-upgrades"].Default != "auto" || schema.Properties["max-replacement-bytes"].Default != float64(0) {
		t.Fatal("schema defaults differ from runtime", err)
	}
}

func TestDependabotOwnership(t *testing.T) {
	const header = "version: 2\nupdates:\n"
	for _, tc := range []struct {
		name, file, updates string
		goOK, npmOK         bool
	}{
		{"npm root", "dependabot.yml", "- package-ecosystem: npm\n  directory: /\n  schedule: {interval: daily}\n", true, false},
		{"gomod root", "dependabot.yaml", "- {package-ecosystem: gomod, directory: '/'}", false, true},
		{"nested", "dependabot.yml", "- {package-ecosystem: gomod, directory: '/sub/'}\n- {package-ecosystem: npm, directories: ['/apps/*', '/lib/**']}", true, true},
		{"wildcard", "dependabot.yml", "- {package-ecosystem: gomod, directories: ['/**']}\n- {package-ecosystem: npm, directories: ['/*']}", false, false},
		{"includes root", "dependabot.yml", "- {package-ecosystem: npm, directories: ['/app','/']}", true, false},
		{"other ecosystem", "dependabot.yml", "- {package-ecosystem: github-actions, directory: '/'}", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, ".github"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, ".github", tc.file), []byte(header+tc.updates), 0600); err != nil {
				t.Fatal(err)
			}
			c := Defaults()
			if c.AllowsUpgrade(root, "Go") != tc.goOK || c.AllowsUpgrade(root, "npm") != tc.npmOK {
				t.Error("incorrect root eligibility")
			}
			c.LibraryUpgrades = "always"
			if !c.AllowsUpgrade(root, "Go") || !c.AllowsUpgrade(root, "npm") || c.AllowsUpgrade(root, "PyPI") {
				t.Error("always applies only to supported ecosystems")
			}
			c.LibraryUpgrades = "never"
			if c.AllowsUpgrade(root, "Go") || c.AllowsUpgrade(root, "npm") {
				t.Error("never authorized an upgrade")
			}
		})
	}
}

func TestDependabotUncertainOwnership(t *testing.T) {
	const prefix = "version: 2\nupdates:\n"
	const other = "- {package-ecosystem: docker, directory: '/'}\n"
	c := Defaults()
	root := t.TempDir()
	dir := filepath.Join(root, ".github")
	file := filepath.Join(dir, "dependabot.yml")
	if !c.AllowsUpgrade(root, "Go") || c.AllowsUpgrade(filepath.Join(root, "missing"), "npm") {
		t.Fatal("distinguish absent configuration from unreadable checkout")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if !c.AllowsUpgrade(root, "npm") {
		t.Fatal("empty .github directory")
	}
	for i, s := range []string{
		"", strings.Repeat(" ", MaxSize+1), "version: 1\nupdates: []", "updates: []", "version: 2\nupdates: []",
		prefix + other + "---\n" + prefix + other, prefix + "- &a {package-ecosystem: docker, directory: '/'}\n- *a\n",
		prefix + "- {package-ecosystem: docker, package-ecosystem: npm, directory: '/'}",
		prefix + "- {package-ecosystem: npm, directories: []}", prefix + "- {package-ecosystem: npm, directories: ['/api', 1]}",
		prefix + "- {package-ecosystem: npm, directory: /, directories: ['/api']}", prefix + "- {package-ecosystem: npm}",
		prefix + "- {package-ecosystem: npm, directory: '../api'}", prefix + "- {package-ecosystem: npm, directory: '/a/../'}",
		prefix + "- {package-ecosystem: npm, directories: ['/a/[']}", prefix + "- {directory: '/'}",
		prefix + other + "nested: " + strings.Repeat("[", 25) + strings.Repeat("]", 25),
	} {
		if err := os.WriteFile(file, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
		if c.AllowsUpgrade(root, "Go") || c.AllowsUpgrade(root, "npm") {
			t.Errorf("permitted ambiguous input %d", i)
		}
	}
	for _, name := range []string{"dependabot.yml", "dependabot.yaml"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(prefix+other), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if c.AllowsUpgrade(root, "Go") {
		t.Error("ambiguous filenames")
	}
}

func TestDependabotRejectsSymlinks(t *testing.T) {
	c := Defaults()
	root := t.TempDir()
	dir := filepath.Join(root, ".github")
	dest := filepath.Join(root, "real")
	if err := os.Mkdir(dest, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dest, dir); err != nil {
		t.Fatal(err)
	}
	if c.AllowsUpgrade(root, "Go") {
		t.Fatal("followed .github symlink")
	}
	if err := os.WriteFile(filepath.Join(dest, "config.yml"), []byte("version: 2\nupdates: [{package-ecosystem: docker, directory: /}]"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dest, ".github"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../config.yml", filepath.Join(dest, ".github", "dependabot.yml")); err != nil {
		t.Fatal(err)
	}
	if c.AllowsUpgrade(dest, "npm") {
		t.Fatal("followed dependabot.yml symlink")
	}
}
