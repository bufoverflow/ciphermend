// Package config resolves the trusted default-branch configuration.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"

	"github.com/bmatcuk/doublestar/v4"
	"github.com/robfig/cron/v3"
	"gopkg.in/yaml.v3"
)

const Path = ".github/ciphermend.yml"
const MaxSize = 64 << 10

type Money string

var amount = regexp.MustCompile(`^(0|[1-9][0-9]*)\.[0-9]{2}$`)

func (m *Money) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag != "!!str" || !amount.MatchString(n.Value) {
		return errors.New("monthly_usd must be a quoted nonnegative decimal with two places")
	}
	*m = Money(n.Value)
	_, err := m.Nanos()
	return err
}
func (m Money) Nanos() (int64, error) {
	if !amount.MatchString(string(m)) {
		return 0, errors.New("invalid monthly_usd")
	}
	cents, err := strconv.ParseInt(strings.ReplaceAll(string(m), ".", ""), 10, 64)
	if err != nil || cents > math.MaxInt64/10_000_000 {
		return 0, errors.New("monthly_usd outside supported range")
	}
	return cents * 10_000_000, nil
}

type Deep struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Cron     string `yaml:"cron" json:"cron"`
	Timezone string `yaml:"timezone" json:"timezone"`
}
type Ignore struct {
	FindingID string     `yaml:"finding_id" json:"finding_id,omitempty"`
	RuleID    string     `yaml:"rule_id" json:"rule_id,omitempty"`
	Reason    string     `yaml:"reason" json:"reason"`
	Expires   *time.Time `yaml:"expires_at" json:"expires_at,omitempty"`
}
type Limits struct {
	OperationLatency    int64    `yaml:"operation_latency_us" json:"operation_latency_us,omitempty"`
	OperationCPU        int64    `yaml:"operation_cpu_us" json:"operation_cpu_us,omitempty"`
	RequireMeasurements bool     `yaml:"require_operations" json:"require_operations,omitempty"`
	Latency             *float64 `yaml:"latency_regression_pct" json:"latency_regression_pct,omitempty"`
	Memory              *float64 `yaml:"peak_memory_regression_pct" json:"peak_memory_regression_pct,omitempty"`
	Artifact            *int64   `yaml:"artifact_growth_bytes" json:"artifact_growth_bytes,omitempty"`
}
type Config struct {
	Version             int        `yaml:"version" json:"version"`
	Updates             []Update   `yaml:"updates" json:"updates,omitempty"`
	Disclosure          Disclosure `yaml:"disclosure" json:"disclosure"`
	CooldownDays        int        `yaml:"cooldown-days" json:"cooldown-days"`
	UrgentLimit         int        `yaml:"urgent-limit" json:"urgent-limit"`
	LibraryUpgrades     string     `yaml:"library-upgrades" json:"library-upgrades"`
	MaxReplacementBytes int64      `yaml:"max-replacement-bytes" json:"max-replacement-bytes"`
	Execution           struct {
		Backend string `yaml:"backend" json:"backend"`
	} `yaml:"execution" json:"execution"`
	Model struct {
		Profile string `yaml:"profile" json:"profile"`
	} `yaml:"model" json:"model"`
	Budget struct {
		Monthly Money `yaml:"monthly_usd" json:"monthly_usd"`
	} `yaml:"budget" json:"budget"`
	Reviews struct {
		Deep     Deep `yaml:"deep" json:"deep"`
		Push     bool `yaml:"on_push" json:"on_push"`
		Advisory bool `yaml:"on_advisory" json:"on_advisory"`
	} `yaml:"reviews" json:"reviews"`
	PRs struct {
		Limit   int  `yaml:"open_limit" json:"open_limit"`
		Drafts  bool `yaml:"investigation_drafts" json:"investigation_drafts"`
		Promote bool `yaml:"auto_promote" json:"auto_promote"`
	} `yaml:"pull_requests" json:"pull_requests"`
	Scope struct {
		Include []string `yaml:"include" json:"include"`
		Exclude []string `yaml:"exclude" json:"exclude"`
	} `yaml:"scope" json:"scope"`
	Validation struct {
		Profile    string `yaml:"profile" json:"profile"`
		JavaScript string `yaml:"javascript" json:"javascript"`
		Limits     Limits `yaml:"limits" json:"limits"`
	} `yaml:"validation" json:"validation"`
	Release struct {
		Mode string `yaml:"mode" json:"mode"`
	} `yaml:"release" json:"release"`
	Ignore []Ignore `yaml:"ignore" json:"ignore"`
}

func Defaults() Config {
	var c Config
	c.Disclosure.PublicRepo = "private"
	c.CooldownDays = 3
	c.UrgentLimit = 10
	c.LibraryUpgrades = "auto"
	c.Reviews.Deep = Deep{true, "0 9 * * 1", "UTC"}
	c.Reviews.Push = true
	c.Reviews.Advisory = true
	c.PRs.Limit = 5
	c.PRs.Drafts = true
	c.PRs.Promote = true
	c.Scope.Include = []string{"**"}
	c.Validation.Profile = "auto"
	c.Validation.JavaScript = "both"
	c.Release.Mode = "prepare"
	return c
}

func inspect(n *yaml.Node, depth int, groupNames bool) error {
	if depth > 12 || n.Kind == yaml.AliasNode || n.Anchor != "" || n.Tag == "!!null" || n.Style&yaml.TaggedStyle != 0 {
		return errors.New("invalid YAML node, alias or deep nesting")
	}
	if n.Kind == yaml.MappingNode {
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Tag != "!!str" {
				return errors.New("keys must be strings")
			}
			if groupNames {
				continue
			}
			switch k.Value {
			case "operation_latency_us", "operation_cpu_us", "version", "open_limit", "artifact_growth_bytes", "max-replacement-bytes", "urgent-limit", "cooldown-days", "open-pull-requests-limit":
				if v.Tag != "!!int" {
					return errors.New("expected integer")
				}
			case "expires_at":
				if v.Tag != "!!str" {
					return errors.New("expiry must be an RFC3339 string")
				}
				if _, err := time.Parse(time.RFC3339, v.Value); err != nil {
					return err
				}
			case "cron", "timezone", "backend", "profile", "javascript", "mode", "reason", "finding_id", "rule_id", "library-upgrades",
				"directory", "interval", "policy", "applies-to", "rule", "algorithm", "public-repo", "private-mirror":
				if v.Tag != "!!str" || strings.TrimSpace(v.Value) == "" {
					return errors.New("expected nonempty string")
				}
			case "require_operations", "enabled", "on_push", "on_advisory", "auto_promote", "investigation_drafts":
				if v.Tag != "!!bool" {
					return errors.New("expected boolean")
				}
			case "include", "exclude", "paths", "rules", "exclude-paths":
				if v.Kind != yaml.SequenceNode {
					return errors.New("expected a list of strings")
				}
				for _, p := range v.Content {
					if p.Tag != "!!str" {
						return errors.New("glob must be a string")
					}
				}
			}
		}
	}
	for i, kid := range n.Content {
		names := !groupNames && n.Kind == yaml.MappingNode && i%2 == 1 && n.Content[i-1].Value == "groups"
		if err := inspect(kid, depth+1, names); err != nil {
			return err
		}
	}
	return nil
}

func Parse(data []byte) (Config, error) {
	c := Defaults()
	if len(data) == 0 || len(data) > MaxSize {
		return c, errors.New("configuration missing or too large")
	}
	var tree yaml.Node
	if err := yaml.Unmarshal(data, &tree); err != nil {
		return c, err
	}
	if err := inspect(&tree, 0, false); err != nil {
		return c, err
	}
	if len(tree.Content) != 1 || tree.Content[0].Kind != yaml.MappingNode {
		return c, errors.New("expected a configuration object")
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return c, err
	}
	if err := d.Decode(new(yaml.Node)); err != io.EOF {
		return c, errors.New("expected a single configuration document")
	}
	if err := c.configureUpdates(tree.Content[0]); err != nil {
		return c, err
	}
	if c.Version != 1 || (c.Execution.Backend != "hosted" && c.Execution.Backend != "github-actions") || c.Model.Profile == "" || c.Release.Mode != "prepare" || c.PRs.Limit < 0 {
		return c, errors.New("invalid version, execution, model, release or PR setting")
	}
	if _, err := c.Budget.Monthly.Nanos(); err != nil {
		return c, err
	}
	switch c.LibraryUpgrades {
	case "auto", "always", "never":
	default:
		return c, errors.New("library-upgrades must be auto, always or never")
	}
	if c.MaxReplacementBytes < 0 {
		return c, errors.New("max-replacement-bytes must be nonnegative")
	}
	if _, err := c.Reviews.Deep.Schedule(); err != nil {
		return c, err
	}
	for _, glob := range append(append([]string{}, c.Scope.Include...), c.Scope.Exclude...) {
		if glob == "" || strings.HasPrefix(glob, "/") || strings.Contains(glob, "..") || !doublestar.ValidatePattern(glob) {
			return c, errors.New("invalid scope glob")
		}
	}
	for _, i := range c.Ignore {
		if (i.FindingID == "") == (i.RuleID == "") || strings.TrimSpace(i.Reason) == "" {
			return c, errors.New("each ignore requires one target and a reason")
		}
	}
	switch c.Validation.JavaScript {
	case "both", "browser", "node":
	default:
		return c, errors.New("validation.javascript must be node, browser or both")
	}
	l := c.Validation.Limits
	if l.OperationLatency < 0 || l.OperationCPU < 0 || l.OperationLatency > 60000000 || l.OperationCPU > 60000000 {
		return c, errors.New("expected operation limits in 0..60000000 microseconds")
	}
	for _, p := range []*float64{l.Latency, l.Memory} {
		if p != nil && (*p < 0 || math.IsNaN(*p) || math.IsInf(*p, 0)) {
			return c, errors.New("invalid validation limit")
		}
	}
	if l.Artifact != nil && *l.Artifact < 0 {
		return c, errors.New("invalid artifact limit")
	}
	return c, nil
}
func (d Deep) Schedule() (cron.Schedule, error) {
	if d.Timezone == "" || d.Timezone == "Local" || len(strings.Fields(d.Cron)) != 5 || strings.Contains(d.Cron, "=") {
		return nil, errors.New("expected IANA timezone and five-field cron")
	}
	if _, err := time.LoadLocation(d.Timezone); err != nil {
		return nil, err
	}
	return cron.ParseStandard(fmt.Sprintf("CRON_TZ=%s %s", d.Timezone, d.Cron))
}
func (d Deep) Next(t time.Time) time.Time {
	if !d.Enabled {
		return time.Time{}
	}
	s, err := d.Schedule()
	if err != nil {
		return time.Time{}
	}
	return s.Next(t).UTC()
}
func (c Config) Includes(path string) bool {
	match := func(globs []string) bool {
		for _, p := range globs {
			if doublestar.MatchUnvalidated(p, path) {
				return true
			}
		}
		return false
	}
	if !match(c.Scope.Include) || match(c.Scope.Exclude) {
		return false
	}
	u, _ := c.updateFor(path)
	return len(c.Updates) == 0 || u != nil
}
func (c Config) Ignored(finding, rule string, now time.Time) bool {
	for _, i := range c.Ignore {
		if i.Expires != nil && !now.Before(*i.Expires) {
			continue
		}
		if (i.FindingID != "" && i.FindingID == finding) || (i.RuleID != "" && i.RuleID == rule) {
			return true
		}
	}
	return false
}
