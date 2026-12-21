package releaseprep

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const (
	compatibility = "Check version 1 and version 2 readers first."
	recovery      = "Restore the earlier producer and readers together."
)

func put(t *testing.T, root, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestPreparePatch(t *testing.T) {
	for _, tc := range []struct{ old, next, ending string }{
		{"1.2.3", "1.2.4", "\n"}, {"v1.2.9", "v1.2.10", "\r\n"}, {"0.0.0", "0.0.1", ""},
		{"1.0.4294967294", "1.0.4294967295", "\n"},
	} {
		t.Run(tc.old, func(t *testing.T) {
			root := t.TempDir()
			put(t, root, "VERSION", tc.old+tc.ending)
			nl := tc.ending
			if nl == "" {
				nl = "\n"
			}
			body := strings.Join([]string{"", "## [" + tc.old + "] - 2026-01-01", "", "- Previous release.", ""}, nl)
			notes := "# Changelog" + nl + body
			put(t, root, "CHANGELOG.md", notes)
			p, err := Prepare(root, 42, compatibility, recovery)
			if err != nil || p == nil || p.Version != tc.next || p.Previous != tc.old || len(p.Files) != 2 ||
				string(p.Files["VERSION"]) != tc.next+tc.ending {
				t.Fatal("wrong version transition", err)
			}
			nextNotes := string(p.Files["CHANGELOG.md"])
			if !strings.HasPrefix(nextNotes, "# Changelog"+nl+nl+"## "+tc.next+nl) || !strings.HasSuffix(nextNotes, body) ||
				!strings.Contains(nextNotes, compatibility) || !strings.Contains(nextNotes, recovery) ||
				strings.Count(nextNotes, "#42.") != 1 || strings.ContainsAny(strings.ReplaceAll(nextNotes, nl, ""), "\r\n") {
				t.Fatal("incorrect release notes")
			}
			for name, want := range map[string]string{"VERSION": tc.old + tc.ending, "CHANGELOG.md": notes} {
				if b, err := os.ReadFile(filepath.Join(root, name)); err != nil || string(b) != want {
					t.Fatal("modified the checkout")
				}
			}
			other, err := Prepare(root, 42, compatibility, recovery)
			if err != nil || !reflect.DeepEqual(p, other) {
				t.Fatal("replay changed results", err)
			}
			for name, content := range p.Files {
				put(t, root, name, string(content))
			}
			hold(t, root, 42, compatibility, recovery)
		})
	}
}

func hold(t *testing.T, root string, pr int, compat, recover string) {
	t.Helper()
	if p, err := Prepare(root, pr, compat, recover); p != nil || err != errHeld {
		t.Fatal("expected an opaque hold with no partial plan")
	}
}

func TestReleaseConventions(t *testing.T) {
	root := t.TempDir()
	hold(t, root, 1, compatibility, recovery)
	put(t, root, "VERSION", "1.2.3")
	hold(t, root, 1, compatibility, recovery)
	put(t, root, "CHANGELOG.md", "# Changelog\n")
	for _, s := range []string{"", "1.2", "1.2.3.4", "1.2.3-beta.1", "1.2.3+build", "1.00.2", "v01.2.3", "1.2.03", "1.2.-1", "V1.2.3", "1.2.3 ", " 1.2.3", "1.2.3\n\n", "1.2.3\n4.5.6", "1.2.3\r", "1.2.3\x00", "1.2.3\xff", "4294967296.0.0", "1.4294967296.0", "0.0.4294967295", "1.2." + strings.Repeat("1", 256)} {
		put(t, root, "VERSION", s)
		hold(t, root, 1, compatibility, recovery)
	}
	put(t, root, "VERSION", "1.2.3\n")
	for _, s := range []string{"", "# Changes\n", "# Changelog\n# Other", "## Changelog\n", "# Changelog\n## Unreleased", "# Changelog\n## [v1.2.4]", "# Changelog\n## 2.0.0", "# Changelog\n## 1.2.3\n## 1.2.3", "# Changelog\n## 1.1.1\n## 1.2.2", "# Changelog\n<!-- ciphermend:begin -->", "# Changelog\n<script>bad</script>", "# Changelog\n\x00", "# Changelog\n\xff", "# Changelog\n\u202e", "# Changelog\r\nline\n", "# Changelog\n" + strings.Repeat("x", maxNotes)} {
		put(t, root, "CHANGELOG.md", s)
		hold(t, root, 1, compatibility, recovery)
	}
}

func TestReleaseNoteInjection(t *testing.T) {
	root := t.TempDir()
	put(t, root, "VERSION", "v1.2.3\n")
	put(t, root, "CHANGELOG.md", "# CHANGELOG")
	if p, err := Prepare(root, 42, compatibility, recovery); err != nil || p == nil {
		t.Fatal("heading-only changelog rejected", err)
	}
	for _, s := range []string{"", " ", " @maintainer", "alert @everyone", "oops\n## injected", "foo\rbar", "foo\u202ebar", "example: <script>", "change [text](https://example.invalid)", "https://example.invalid", "see #42", "try `echo hello`", "<!-- release -->", strings.Repeat("x", 1025)} {
		hold(t, root, 42, s, recovery)
		hold(t, root, 42, compatibility, s)
	}
	hold(t, root, 0, compatibility, recovery)
	hold(t, root, -1, compatibility, recovery)
}

func TestReleaseSymlinks(t *testing.T) {
	for _, name := range []string{"VERSION", "CHANGELOG.md"} {
		root := t.TempDir()
		for path, value := range map[string]string{"VERSION": "1.2.3", "CHANGELOG.md": "# Changelog\n"} {
			if path == name {
				put(t, root, "linked", value)
				if err := os.Symlink("linked", filepath.Join(root, path)); err != nil {
					t.Fatal(err)
				}
			} else {
				put(t, root, path, value)
			}
		}
		hold(t, root, 1, compatibility, recovery)
	}
	base := t.TempDir()
	put(t, base, "VERSION", "1.2.3")
	put(t, base, "CHANGELOG.md", "# Changelog\n")
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(base, link); err != nil {
		t.Fatal(err)
	}
	hold(t, link, 1, compatibility, recovery)
}
