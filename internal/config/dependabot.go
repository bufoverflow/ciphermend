package config

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// AllowsUpgrade checks ownership of a root manifest in an immutable checkout.
// It never grants edit authority or changes advisory matching. Unclear ownership
// defers a plain upgrade in auto mode.
func (c Config) AllowsUpgrade(root, ecosystem string) bool {
	var target string
	switch ecosystem {
	case "Go":
		target = "gomod"
	case "npm":
		target = "npm"
	default:
		return false
	}
	switch c.LibraryUpgrades {
	case "always":
		return true
	case "auto":
	default:
		return false
	}

	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() {
		return false
	}
	repo, err := os.OpenRoot(root)
	if err != nil {
		return false
	}
	defer repo.Close()
	info, err = repo.Lstat(".github")
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil || !info.IsDir() {
		return false
	}
	dir, err := repo.OpenRoot(".github")
	if err != nil {
		return false
	}
	defer dir.Close()
	if opened, err := dir.Stat("."); err != nil || !os.SameFile(info, opened) {
		return false
	}

	var data []byte
	for _, name := range []string{"dependabot.yml", "dependabot.yaml"} {
		fi, err := dir.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		// Both spellings present would make ownership ambiguous.
		if err != nil || data != nil || !fi.Mode().IsRegular() || fi.Size() > MaxSize {
			return false
		}
		f, err := dir.Open(name)
		if err != nil {
			return false
		}
		defer f.Close()
		if current, err := f.Stat(); err != nil || !os.SameFile(fi, current) {
			return false
		}
		data, err = io.ReadAll(io.LimitReader(f, MaxSize+1))
		if err != nil || len(data) == 0 || len(data) > MaxSize {
			return false
		}
	}
	return data == nil || unclaimedRoot(data, target)
}

// Validate the ownership fields without interpreting schedules, credentials,
// labels or other update settings. Reject aliases before decoding any values.
func unclaimedRoot(data []byte, target string) bool {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if decoder.Decode(&doc) != nil || decoder.Decode(new(yaml.Node)) != io.EOF || !safeDependabotNode(&doc, 0) {
		return false
	}
	var cfg map[string]any
	if doc.Decode(&cfg) != nil || cfg["version"] != 2 {
		return false
	}
	updates, _ := cfg["updates"].([]any)
	if len(updates) == 0 {
		return false
	}
	for _, raw := range updates {
		update, _ := raw.(map[string]any)
		eco, _ := update["package-ecosystem"].(string)
		single, one := update["directory"]
		multi, many := update["directories"]
		if !ecosystemName.MatchString(eco) || one == many {
			return false
		}
		paths, _ := multi.([]any)
		if one {
			paths = []any{single}
		}
		if len(paths) == 0 {
			return false
		}
		for _, path := range paths {
			pattern, _ := path.(string)
			covers, ok := coversRoot(pattern, many)
			if !ok || covers && eco == target {
				return false
			}
		}
	}
	return true
}

func safeDependabotNode(n *yaml.Node, depth int) bool {
	if depth > 16 || n.Kind == yaml.AliasNode || n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 || n.Tag == "!!null" {
		return false
	}
	if n.Kind == yaml.MappingNode {
		seen := map[string]bool{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Tag != "!!str" || seen[key.Value] {
				return false
			}
			seen[key.Value] = true
		}
	}
	for _, child := range n.Content {
		if !safeDependabotNode(child, depth+1) {
			return false
		}
	}
	return true
}

var ecosystemName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// Only slash-prefixed literal paths and star patterns are understood.
// A pattern containing only stars could cover the root, so defer to Dependabot.
func coversRoot(pattern string, many bool) (covers, valid bool) {
	if pattern == "/" {
		return true, true
	}
	if !strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "\\?[]{}!\x00\r\n\t") ||
		!many && strings.Contains(pattern, "*") {
		return false, false
	}
	covers = true
	for part := range strings.SplitSeq(strings.TrimSuffix(pattern[1:], "/"), "/") {
		if part == "" || part == "." || part == ".." || strings.TrimSpace(part) != part ||
			strings.Contains(part, "**") && part != "**" {
			return false, false
		}
		if part != "*" && part != "**" {
			covers = false
		}
	}
	return covers, true
}
