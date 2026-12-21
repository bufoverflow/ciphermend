package config

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestOwnerExample(t *testing.T) {
	b, err := os.ReadFile("../../docs/examples/ciphermend-updates.yml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.Execution.Backend != "hosted" || c.Model.Profile != "offline" || c.Budget.Monthly != "0.00" || c.Disclosure.PublicRepo != "private" ||
		c.CooldownDays != 3 || c.UpdateLimit("lib/a.js", "planned") != 5 || c.UpdateLimit("lib/a.js", "now") != 10 || c.Reviews.Deep != Defaults().Reviews.Deep ||
		!c.Reviews.Push || !c.Reviews.Advisory || !c.Includes("tools/git-objects/a.go") {
		t.Fatal("unexpected owner defaults")
	}
	if !c.UpdateIgnored("tools/git-objects/a.go", "SHA-1", "") || c.UpdateIgnored("tools/git-objects/a.go", "SHA-256", "") ||
		c.UpdateIgnored("tools/cache/a.go", "SHA-1", "") || c.UpdateGroup("a.go", "proto.tls.version", "planned") != "tls-config" ||
		c.UpdateGroup("a.go", "proto.tls.version", "now") != "" || c.UpdateGroup("a.go", "proto.other", "planned") != "" {
		t.Fatal("wrong ignore conjunction or group membership")
	}
	raw, err := json.Marshal(c)
	var stored Config
	if err != nil || json.Unmarshal(raw, &stored) != nil || !reflect.DeepEqual(c, stored) {
		t.Fatal("owner policy changed after storage")
	}
}

func TestOwnerDirectoryPolicy(t *testing.T) {
	c, err := Parse([]byte(`version: 1
updates:
  - directory: /api
    exclude-paths: ["fixtures/**"]
    open-pull-requests-limit: 0
    schedule: {interval: monthly}
    ignore:
      - {rule: "crypto.*", paths: ["vendor/**"], reason: "Owned upstream."}
  - directory: /api-v2
    schedule: {interval: monthly}
    open-pull-requests-limit: 7
    groups:
      version: {applies-to: now, rules: ["crypto.*"]}
      tests: {applies-to: now, rules: ["*.test"]}
scope: {exclude: ["**/tmp/**"]}
model: {profile: custom}
execution: {backend: github-actions}
budget: {monthly_usd: '2.00'}
reviews: {on_push: false}
cooldown-days: 0
urgent-limit: 2
disclosure: {private-mirror: org/private-repo}
`))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Includes("api/lib/a.ts") || !c.Includes("api-v2/lib/a.ts") || c.Includes("api2/a") || c.Includes("api/fixtures/a") || c.Includes("api-v2/tmp/a") ||
		c.Includes("api/../lib") || c.UpdateLimit("api/a", "planned") != 0 || c.UpdateLimit("api/a", "now") != 2 || c.UpdateLimit("api-v2/a", "planned") != 7 ||
		c.UpdateLimit("api/fixtures/a", "now") != 0 || c.UpdateLimit("other/a", "planned") != 0 {
		t.Fatal("directory boundary, exclusion or limit mismatch")
	}
	if !c.UpdateIgnored("api/vendor/x", "", "crypto.test") || c.UpdateIgnored("api-v2/vendor/x", "", "crypto.test") ||
		c.UpdateIgnored("api/vendor/x", "", "other") || c.UpdateGroup("api-v2/a", "crypto.call", "now") != "version" || c.UpdateGroup("api-v2/a", "crypto.test", "now") != "" {
		t.Fatal("ignored wrong directory or assigned ambiguous group")
	}
	if c.Execution.Backend != "github-actions" || c.Model.Profile != "custom" || c.Budget.Monthly != "2.00" || c.CooldownDays != 0 || c.Reviews.Push ||
		c.Disclosure.PrivateMirror != "org/private-repo" || c.Disclosure.PublicRepo != "private" {
		t.Fatal("owner settings were changed")
	}
}

func TestOwnerSchedulesAndLegacyLimits(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for interval, want := range map[string]string{"daily": "2026-12-23T09:00:00Z", "weekly": "2026-12-28T09:00:00Z", "monthly": "2027-01-01T09:00:00Z"} {
		c, err := Parse([]byte("version: 1\nupdates: [{directory: '/', schedule: {interval: " + interval + "}}]"))
		if err != nil || c.Reviews.Deep.Next(now).Format(time.RFC3339) != want || c.Updates[0].Policy != "nist" {
			t.Error(interval, err)
		}
	}
	const legacy = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: offline}\nbudget: {monthly_usd: '0.00'}\npull_requests: {open_limit: 0}\n"
	for tail, want := range map[string]int{"": 0, "urgent-limit: 2": 2} {
		c, err := Parse([]byte(legacy + tail))
		if err != nil || c.UpdateLimit("a.go", "now") != want || c.UpdateLimit("a.go", "planned") != 0 || !c.Includes("a.go") {
			t.Error("legacy limits changed", err)
		}
	}
}

func TestOwnerRejectsInvalidOrAmbiguousSettings(t *testing.T) {
	for _, update := range []string{
		"[]", "[{}]", "[{directory: /api}, {directory: /api/v2}]", "[{directory: /}, {directory: /other}]",
		"[{directory: /a, schedule: {interval: daily}}, {directory: /b}]",
		"[{directory: /, schedule: {interval: hourly}}]", "[{directory: /, schedule: {cronjob: '0 0 * * *'}}]",
		"[{directory: /, policy: unchecked}]", "[{directory: /, exclude-paths: ['../secret']}]",
		"[{directory: /, open-pull-requests-limit: -1}]", "[{directory: /, open-pull-requests-limit: '1'}]",
		"[{directory: /, groups: {test: {applies-to: both, rules: ['*']}}}]", "[{directory: /, groups: {test: {applies-to: now, rules: [true]}}}]",
		"[{directory: /, groups: {test: {applies-to: now, rules: []}}}]", "[{directory: /, ignore: [{reason: reason}]}]",
		"[{directory: /, ignore: [{algorithm: SHA-1}]}]", "[{directory: /, ignore: [{algorithm: SHA-1, paths: [], reason: x}]}]",
		"[{directory: /, ignore: [{rule: x, paths: ['/abs'], reason: reason}]}]", "[{directory: /, ignore: [{rule: x, reason: ' '}]}]",
		"[{directory: /, unknown: true}]", "[{directory: /, open-pull-requests-limit: 1}]\npull_requests: {open_limit: 0}",
	} {
		if _, err := Parse([]byte("version: 1\nupdates: " + update)); err == nil {
			t.Errorf("accepted %q", update)
		}
	}
	for _, dir := range []string{"", ".", "/.", "./a", "a", "/a/", "//api", "/api/..", "/api/*", "/a\\b"} {
		if _, err := Parse([]byte("version: 1\nupdates: [{directory: '" + dir + "'}]")); err == nil {
			t.Errorf("accepted %q", dir)
		}
	}
	for _, setting := range []string{"execution: {}", "model: {}", "budget: {}", "reviews: {deep: {enabled: false}}", "disclosure: {public-repo: public}", "disclosure: {private-mirror: '../owner'}", "disclosure: {private-mirror: 'org/repo/x'}", "urgent-limit: -1", "cooldown-days: 3651", "cooldown-days: 0.2", "cooldown-days: -1", "urgent-limit: null", "updates: []", "registry: {ref: code}"} {
		if _, err := Parse([]byte("version: 1\nupdates: [{directory: /}]\n" + setting)); err == nil {
			t.Errorf("accepted %q", setting)
		}
	}
	if _, err := Parse([]byte("version: 1\nupdates:\n" + strings.Repeat("  - directory: /api\n", 65))); err == nil {
		t.Fatal("accepted oversized updates")
	}
}
