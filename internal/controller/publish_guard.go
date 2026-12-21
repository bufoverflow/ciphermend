package controller

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"regexp"
)

// A bounded upper estimate counts deleted and added lines in the span between
// common prefixes and suffixes. Distant edits may need separate PRs.
func changedSpan(base, patch []byte) int {
	a, b := bytes.SplitAfter(base, []byte{'\n'}), bytes.SplitAfter(patch, []byte{'\n'})
	for len(a) > 0 && len(b) > 0 && bytes.Equal(a[0], b[0]) {
		a, b = a[1:], b[1:]
	}
	for len(a) > 0 && len(b) > 0 && bytes.Equal(a[len(a)-1], b[len(b)-1]) {
		a, b = a[:len(a)-1], b[:len(b)-1]
	}
	count := 0
	for _, lines := range [][][]byte{a, b} {
		for _, line := range lines {
			if len(line) > 0 {
				count++
			}
		}
	}
	return count
}

var secretPattern = regexp.MustCompile(`(?i)-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16}|sk-[a-zA-Z0-9_-]{24,})\b`)

func checkPublication(root string, files map[string][]byte, body, notes string) error {
	rejected := errors.New("publication exceeds change limits or contains sensitive material")
	if len(files) > 20 || secretPattern.MatchString(body) || secretPattern.MatchString(notes) {
		return rejected
	}
	dir, err := os.OpenRoot(root)
	if err != nil {
		return rejected
	}
	defer dir.Close()
	changed := 0
	for path, data := range files {
		if !fs.ValidPath(path) || len(data) > 4<<20 || secretPattern.Match(data) || secretPattern.MatchString(path) {
			return rejected
		}
		var base []byte
		info, e := dir.Lstat(path)
		if e == nil {
			if !info.Mode().IsRegular() || info.Size() > 4<<20 {
				return rejected
			}
			base, e = dir.ReadFile(path)
			if e != nil || secretPattern.Match(base) {
				return rejected
			}
		} else if !errors.Is(e, fs.ErrNotExist) {
			return rejected
		}
		changed += changedSpan(base, data)
		if changed > 800 {
			return rejected
		}
	}
	return nil
}
