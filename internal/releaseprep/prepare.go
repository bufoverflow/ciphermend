// Package releaseprep prepares a narrow patch-release proposal from an
// immutable checkout. The controller must authorize the repository, validate
// the merged repair and recheck the head before publishing a draft PR.
package releaseprep

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/semver"
)

type Plan struct {
	Files             map[string][]byte
	Previous, Version string
}

const maxNotes = 256 << 10

var (
	errHeld        = errors.New("release preparation requires review of version or changelog conventions")
	versionPattern = regexp.MustCompile(`^(v?)(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	plainNote      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 .,:'()+/-]*$`)
)

func read(dir *os.Root, name string, limit int64) ([]byte, error) {
	info, err := dir.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errHeld
	}
	f, err := dir.Open(name)
	if err != nil {
		return nil, errHeld
	}
	defer f.Close()
	if current, err := f.Stat(); err != nil || !os.SameFile(info, current) {
		return nil, errHeld
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) != info.Size() || len(b) == 0 || !utf8.Valid(b) {
		return nil, errHeld
	}
	return b, nil
}

func safeNote(s string) bool {
	return len(s) <= 1024 && strings.TrimSpace(s) == s && plainNote.MatchString(s) && !strings.Contains(s, "://") && !strings.Contains(strings.ToLower(s), "www.")
}

func increment(version string) string {
	parts := versionPattern.FindStringSubmatch(version)
	if parts == nil {
		return ""
	}
	var patch uint64
	for _, text := range parts[2:] {
		n, err := strconv.ParseUint(text, 10, 32)
		if err != nil {
			return ""
		}
		patch = n
	}
	if patch == 1<<32-1 {
		return ""
	}
	return fmt.Sprintf("%s%s.%s.%d", parts[1], parts[2], parts[3], patch+1)
}

func changelog(data []byte, version string, pr int, compatibility, recovery string) []byte {
	nl := "\n"
	if bytes.Contains(data, []byte("\r\n")) {
		nl = "\r\n"
	}
	text := string(data)
	title, body, _ := strings.Cut(text, nl)
	if !strings.EqualFold(title, "# Changelog") {
		return nil
	}
	ref := fmt.Sprintf("pull request #%d.", pr)
	upper := "v" + strings.TrimPrefix(version, "v")
	for line := range strings.SplitSeq(body, nl) {
		for _, r := range line {
			if r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)) {
				return nil
			}
		}
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "# ") || strings.ContainsAny(trim, "<>") || strings.Contains(trim, ref) {
			return nil
		}
		if strings.HasPrefix(trim, "## ") {
			// Require an unambiguous descending history. A pending release,
			// conflicting version or unrecognized convention needs a maintainer.
			heading := strings.Fields(trim)[1]
			if strings.HasPrefix(heading, "[") && strings.HasSuffix(heading, "]") {
				heading = heading[1 : len(heading)-1]
			}
			normalized := "v" + strings.TrimPrefix(heading, "v")
			if !versionPattern.MatchString(heading) || semver.Compare(normalized, upper) >= 0 {
				return nil
			}
			upper = normalized
		}
	}
	block := strings.Join([]string{title, "", "## " + version, "", "- Core library repair from " + ref, "- **Compatibility** " + compatibility, "- **Recovery** " + recovery, ""}, nl)
	if body != "" && !strings.HasPrefix(body, nl) {
		block += nl
	}
	if len(block)+len(body) > maxNotes {
		return nil
	}
	return []byte(block + body)
}

// Prepare is deterministic and never writes files, invokes package tools,
// tags a commit or publishes a release. Unsupported repositories stay held.
func Prepare(root string, pr int, compatibility, recovery string) (*Plan, error) {
	if pr <= 0 || !safeNote(compatibility) || !safeNote(recovery) {
		return nil, errHeld
	}
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return nil, errHeld
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return nil, errHeld
	}
	defer dir.Close()
	if opened, err := dir.Stat("."); err != nil || !os.SameFile(info, opened) {
		return nil, errHeld
	}
	raw, err := read(dir, "VERSION", 64)
	if err != nil {
		return nil, errHeld
	}
	old := strings.TrimSuffix(string(raw), "\r\n")
	if len(old) == len(raw) {
		old = strings.TrimSuffix(old, "\n")
	}
	next := increment(old)
	if next == "" {
		return nil, errHeld
	}
	notes, err := read(dir, "CHANGELOG.md", maxNotes)
	if err != nil {
		return nil, errHeld
	}
	b := changelog(notes, next, pr, compatibility, recovery)
	if b == nil {
		return nil, errHeld
	}
	return &Plan{Previous: old, Version: next, Files: map[string][]byte{"VERSION": append([]byte(next), raw[len(old):]...), "CHANGELOG.md": b}}, nil
}
