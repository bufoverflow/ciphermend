package config

import (
	"errors"
	"io/fs"
	"regexp"
	"strings"

	"github.com/bmatcuk/doublestar/v4"
	"gopkg.in/yaml.v3"
)

type Disclosure struct {
	PublicRepo    string `yaml:"public-repo" json:"public-repo"`
	PrivateMirror string `yaml:"private-mirror" json:"private-mirror,omitempty"`
}

type Update struct {
	Directory string   `yaml:"directory" json:"directory"`
	Exclude   []string `yaml:"exclude-paths" json:"exclude-paths,omitempty"`
	Schedule  struct {
		Interval string `yaml:"interval" json:"interval"`
	} `yaml:"schedule" json:"schedule"`
	Policy    string                 `yaml:"policy" json:"policy"`
	OpenLimit *int                   `yaml:"open-pull-requests-limit" json:"open-pull-requests-limit,omitempty"`
	Groups    map[string]UpdateGroup `yaml:"groups" json:"groups,omitempty"`
	Ignore    []UpdateIgnore         `yaml:"ignore" json:"ignore,omitempty"`
}

type UpdateGroup struct {
	AppliesTo string   `yaml:"applies-to" json:"applies-to"`
	Rules     []string `yaml:"rules" json:"rules"`
}

type UpdateIgnore struct {
	Algorithm string   `yaml:"algorithm" json:"algorithm,omitempty"`
	Rule      string   `yaml:"rule" json:"rule,omitempty"`
	Paths     []string `yaml:"paths" json:"paths,omitempty"`
	Reason    string   `yaml:"reason" json:"reason"`
}

var (
	mirrorName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	groupName     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,62}$`)
	algorithmName = regexp.MustCompile(`^[A-Z0-9][A-Z0-9._/-]{0,95}$`)
	rulePattern   = regexp.MustCompile(`^[A-Za-z0-9*?][A-Za-z0-9_.*?-]{0,127}$`)
)

func field(n *yaml.Node, key string) *yaml.Node {
	if n != nil && n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i+1]
			}
		}
	}
	return nil
}

func (c *Config) configureUpdates(doc *yaml.Node) error {
	if c.Disclosure.PublicRepo != "private" || c.Disclosure.PrivateMirror != "" && !mirrorName.MatchString(c.Disclosure.PrivateMirror) {
		return errors.New("disclosure requires private handling and an optional owner/repository private-mirror")
	}
	if c.CooldownDays < 0 || c.CooldownDays > 3650 || c.UrgentLimit < 0 {
		return errors.New("expected cooldown-days in 0..3650 and nonnegative urgent-limit")
	}
	// Preserve the original repository-wide disable switch.
	if c.PRs.Limit == 0 && field(doc, "urgent-limit") == nil {
		c.UrgentLimit = 0
	}
	if field(doc, "updates") == nil {
		return nil
	}
	if len(c.Updates) == 0 || len(c.Updates) > 64 || field(field(doc, "reviews"), "deep") != nil {
		return errors.New("use 1..64 updates and omit reviews.deep when updates control the schedule")
	}
	// Only the new shorthand defaults operator settings, and only when the
	// entire block was omitted. A partial explicit block remains invalid.
	if field(doc, "execution") == nil {
		c.Execution.Backend = "hosted"
	}
	if field(doc, "model") == nil {
		c.Model.Profile = "offline"
	}
	if field(doc, "budget") == nil {
		c.Budget.Monthly = "0.00"
	}
	explicitLimit := field(field(doc, "pull_requests"), "open_limit") != nil
	for i := range c.Updates {
		u := &c.Updates[i]
		if u.Policy == "" {
			u.Policy = "nist"
		}
		if u.Policy != "nist" {
			return errors.New("unsupported policy, expected nist")
		}
		if u.Schedule.Interval == "" {
			u.Schedule.Interval = "weekly"
		}
		if i > 0 && c.Updates[0].Schedule != u.Schedule {
			return errors.New("all updates must share one schedule")
		}
		switch u.Schedule.Interval {
		case "daily":
			c.Reviews.Deep.Cron = "0 9 * * *"
		case "weekly":
			c.Reviews.Deep.Cron = "0 9 * * 1"
		case "monthly":
			c.Reviews.Deep.Cron = "0 9 1 * *"
		default:
			return errors.New("expected daily, weekly or monthly schedule interval")
		}
		if u.OpenLimit != nil && (*u.OpenLimit < 0 || explicitLimit && *u.OpenLimit > c.PRs.Limit) {
			return errors.New("planned update limit must be nonnegative and within any explicit pull_requests.open_limit")
		}
		if err := u.validate(); err != nil {
			return err
		}
		for _, prior := range c.Updates[:i] {
			a, b := prefix(prior.Directory), prefix(u.Directory)
			if strings.HasPrefix(a, b) || strings.HasPrefix(b, a) {
				return errors.New("overlapping update directories")
			}
		}
	}
	return nil
}

func prefix(dir string) string {
	if dir == "/" {
		return ""
	}
	return dir[1:] + "/"
}

func validUpdatePaths(globs []string) bool {
	if len(globs) > 64 {
		return false
	}
	for _, g := range globs {
		if !fs.ValidPath(g) || g == "." || len(g) > 256 || strings.ContainsAny(g, "{}\\\x00\r\n") ||
			strings.Count(g, "**") > 4 || !doublestar.ValidatePattern(g) {
			return false
		}
	}
	return true
}

func (u Update) validate() error {
	if u.Directory != "/" && (!strings.HasPrefix(u.Directory, "/") || u.Directory == "/." ||
		len(u.Directory) > 1024 || !fs.ValidPath(u.Directory[1:]) || strings.ContainsAny(u.Directory, "?*[]{}\\:\x00\r\n")) {
		return errors.New("expected a literal repository directory starting with /")
	}
	if !validUpdatePaths(u.Exclude) || len(u.Groups) > 32 || len(u.Ignore) > 64 {
		return errors.New("invalid excluded paths or too many groups or ignores")
	}
	for name, g := range u.Groups {
		if !groupName.MatchString(name) || g.AppliesTo != "planned" && g.AppliesTo != "now" || len(g.Rules) == 0 || len(g.Rules) > 64 {
			return errors.New("each named update group requires applies-to and 1..64 rules")
		}
		for _, rule := range g.Rules {
			if !rulePattern.MatchString(rule) {
				return errors.New("invalid group rule pattern")
			}
		}
	}
	for _, i := range u.Ignore {
		if i.Algorithm == "" && i.Rule == "" && len(i.Paths) == 0 || strings.TrimSpace(i.Reason) == "" ||
			i.Algorithm != "" && !algorithmName.MatchString(i.Algorithm) || i.Rule != "" && !rulePattern.MatchString(i.Rule) ||
			i.Paths != nil && len(i.Paths) == 0 || !validUpdatePaths(i.Paths) {
			return errors.New("invalid update ignore, supply a selector and reason")
		}
	}
	return nil
}

func matchesAny(patterns []string, value string) bool {
	for _, g := range patterns {
		if doublestar.MatchUnvalidated(g, value) {
			return true
		}
	}
	return false
}

// Update paths are relative to their own directory. A slash boundary keeps
// /api from selecting /api-v2 or a file called api.
func (c Config) updateFor(path string) (*Update, string) {
	if !fs.ValidPath(path) || path == "." || strings.ContainsRune(path, '\\') {
		return nil, ""
	}
	for i := range c.Updates {
		u := &c.Updates[i]
		if local, ok := strings.CutPrefix(path, prefix(u.Directory)); ok && !matchesAny(u.Exclude, local) {
			return u, local
		}
	}
	return nil, ""
}

func (c Config) UpdateLimit(path, priority string) int {
	u, _ := c.updateFor(path)
	if len(c.Updates) > 0 && u == nil {
		return 0
	}
	if priority == "now" {
		return c.UrgentLimit
	}
	if u != nil && u.OpenLimit != nil {
		return *u.OpenLimit
	}
	return c.PRs.Limit
}

func (c Config) UpdateIgnored(path, algorithm, rule string) bool {
	u, local := c.updateFor(path)
	if u == nil {
		return false
	}
	for _, i := range u.Ignore {
		if (i.Algorithm == "" || i.Algorithm == algorithm) &&
			(i.Rule == "" || doublestar.MatchUnvalidated(i.Rule, rule)) &&
			(len(i.Paths) == 0 || matchesAny(i.Paths, local)) {
			return true
		}
	}
	return false
}

// Multiple matching labels are ambiguous. Return no group rather than
// allowing map iteration order to choose one.
func (c Config) UpdateGroup(path, rule, priority string) string {
	u, _ := c.updateFor(path)
	if u == nil {
		return ""
	}
	var found string
	for name, g := range u.Groups {
		if g.AppliesTo == priority && matchesAny(g.Rules, rule) {
			if found != "" {
				return ""
			}
			found = name
		}
	}
	return found
}
