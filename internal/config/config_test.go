package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestExample(t *testing.T) {
	b, err := os.ReadFile("../../docs/examples/ciphermend.yml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.Validation.JavaScript != "both" || c.Reviews.Deep.Next(time.Date(2026, 12, 20, 1, 0, 0, 0, time.UTC)).Format(time.RFC3339) != "2026-12-21T09:00:00Z" || !c.Includes("a/b.go") {
		t.Fatal(c)
	}
}
func TestPolicy(t *testing.T) {
	const s = "version: 1\nexecution: {backend: hosted}\nmodel: {profile: local}\nbudget: {monthly_usd: '5.00'}\n"
	for _, runtime := range []string{"node", "browser", "both", "shell", "true", "null"} {
		_, err := Parse([]byte(s + "validation: {javascript: " + runtime + "}"))
		if (err == nil) != (runtime == "node" || runtime == "browser" || runtime == "both") {
			t.Fatalf("unexpected admission for %s: %v", runtime, err)
		}
	}
	for _, bad := range []string{s + "oops: yes", s + "execution: {}", s + "---\nversion: 2", s + "ignore: [{reason: 'why', rule_id: x, finding_id: y}]", s + "validation: {limits: {latency_regression_pct: .nan}}", strings.Replace(s, "'5.00'", "5.00", 1), s + "scope: {include: ['../x']}", s + "reviews: {deep: {timezone: bad/location}}", s + "reviews: {deep: {cron: 'not cron'}}", s + "pull_requests: {auto_promote: yes}"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	c, err := Parse([]byte(s + "scope: {exclude: ['**/mock/**']}\nignore: [{reason: 'why', rule_id: x, expires_at: '2027-01-01T00:00:00Z'}]"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Includes("lib/mock/example.go") || !c.Includes("lib/foo.go") || !c.Ignored("a", "x", time.Unix(0, 0)) || c.Ignored("a", "x", time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal(c)
	}
}
