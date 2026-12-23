package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"gopkg.in/yaml.v3"
)

const initPin = "1234abcd1234abcd1234abcd1234abcd1234abcd"
const callerPath = ".github/workflows/ciphermend-prs.yml"

func runInit(t *testing.T, dir string, more ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := execute(t.Context(), append([]string{"init", "-root", dir}, more...), &out)
	return out.String(), err
}

func readInitFile(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInitReviewCaller(t *testing.T) {
	for _, tc := range []struct {
		provider, budget, cron, secret string
		osv                            bool
		args                           []string
	}{
		{"offline", "0.00", "0 9 * * 1", "", false, nil},
		{"runner-qwen", "1.00", "0 9 * * 1", "", false, []string{"-provider", "runner-qwen", "-monthly-usd", "1.00"}},
		{"anthropic", "2.50", "0 9 * * *", "ANTHROPIC_API_KEY", false, []string{"-provider", "anthropic", "-monthly-usd", "2.50", "-interval", "daily"}},
		{"openai", "0.01", "0 9 1 * *", "OPENAI_API_KEY", true, []string{"-provider", "openai", "-monthly-usd", "0.01", "-interval", "monthly", "-osv"}},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			dir := t.TempDir()
			for _, key := range []string{"CIPHERMEND_REVIEW_KEY", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GITHUB_TOKEN"} {
				t.Setenv(key, "secret-canary")
			}
			out, err := runInit(t, dir, append([]string{"-ref", initPin}, tc.args...)...)
			if err != nil {
				t.Fatal(err)
			}
			policy := readInitFile(t, dir, config.Path)
			cfg, err := config.Parse([]byte(policy))
			if err != nil || cfg.Version != 1 || cfg.Reviews.Deep.Cron != tc.cron || cfg.Execution.Backend != "hosted" ||
				cfg.Validation.Profile != "auto" || cfg.Validation.JavaScript != "node" || string(cfg.Budget.Monthly) != tc.budget ||
				cfg.Model.Profile != tc.provider || len(cfg.Updates) != 1 || cfg.Updates[0].Directory != "/" || cfg.UpdateLimit("file", "planned") != 5 {
				t.Fatal("unexpected repository policy", err)
			}
			caller := readInitFile(t, dir, callerPath)
			if strings.Contains(out+policy+caller, "secret-canary") || !strings.Contains(out, "gh workflow run ciphermend-prs.yml -f initialize=true") ||
				!strings.Contains(out, "openssl rand -base64 32 | gh secret set CIPHERMEND_REVIEW_KEY") || !strings.Contains(out, "Allow GitHub Actions") {
				t.Fatal("incorrect setup instructions or secret in output")
			}
			var got map[string]any
			if err := yaml.Unmarshal([]byte(caller), &got); err != nil {
				t.Fatal(err)
			}
			wantSecrets := map[string]any{"CIPHERMEND_REVIEW_KEY": "${{ secrets.CIPHERMEND_REVIEW_KEY }}"}
			if tc.secret != "" {
				wantSecrets[tc.secret] = "${{ secrets." + tc.secret + " }}"
				if !strings.Contains(out, "gh secret set "+tc.secret) {
					t.Fatal("missing provider key instructions")
				}
			}
			events, _ := got["on"].(map[string]any)
			manual, _ := events["workflow_dispatch"].(map[string]any)
			inputs, _ := manual["inputs"].(map[string]any)
			init, _ := inputs["initialize"].(map[string]any)
			if got["name"] != "Ciphermend PRs" || len(events) != 2 || init["type"] != "boolean" || init["default"] != false ||
				!reflect.DeepEqual(events["schedule"], []any{map[string]any{"cron": tc.cron}}) {
				t.Fatal("unexpected trigger or dispatch default")
			}
			wantJob := map[string]any{
				"uses":        "bufoverflow/ciphermend/.github/workflows/review.yml@" + initPin,
				"if":          "github.ref == format('refs/heads/{0}', github.event.repository.default_branch)",
				"permissions": map[string]any{"contents": "write", "pull-requests": "write", "checks": "write"},
				"secrets":     wantSecrets,
				"with": map[string]any{
					"provider": tc.provider, "monthly-usd": tc.budget, "osv": tc.osv,
					"initialize": "${{ github.event_name == 'workflow_dispatch' && inputs.initialize }}",
				},
			}
			if !reflect.DeepEqual(got["permissions"], map[string]any{}) || !reflect.DeepEqual(got["jobs"], map[string]any{"review": wantJob}) {
				t.Fatal("unexpected permissions, secrets, inputs or workflow pin")
			}
		})
	}
}

func TestInitReviewRejectsInvalidFlags(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		nil, {"-ref", "main"}, {"-ref", strings.ToUpper(initPin)}, {"-ref", strings.Repeat("0", 40)}, {"-ref", initPin + "\n"},
		{"-ref", initPin, "extra"}, {"-ref", initPin, "-interval", "weekly\non: push"},
		{"-ref", initPin, "-provider", "custom"}, {"-ref", initPin, "-provider", "openai"},
		{"-ref", initPin, "-monthly-usd", "1.00"}, {"-ref", initPin, "-monthly-usd", "0"},
		{"-ref", initPin, "-provider", "anthropic", "-monthly-usd", "1.00'\non: push"},
		{"-ref", initPin, "-provider", "openai", "-monthly-usd", "999999999999.00"},
		{"-ref", initPin, "-provider", "runner-qwen", "-monthly-usd", "1.00", "-osv"},
	} {
		if out, err := runInit(t, dir, args...); err == nil || out != "" {
			t.Fatalf("accepted %q", args)
		}
	}
	if _, err := runInit(t, dir+"/../"+filepath.Base(dir), "-ref", initPin); err == nil {
		t.Fatal("accepted parent traversal")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("invalid input mutated the checkout")
	}
}

func TestInitReviewPreservesExistingPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, config.Path)
	if err := os.Mkdir(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	policy := `# preserve custom settings and comments
version: 1
updates:
  - directory: /src
    open-pull-requests-limit: 7
model:
  profile: runner-qwen
budget:
  monthly_usd: '1.00'
validation:
  javascript: node
`
	args := []string{"-ref", initPin, "-provider", "runner-qwen", "-monthly-usd", "1.00", "-existing"}
	for _, invalid := range []string{
		"unknown: secret-canary", strings.Repeat("x", config.MaxSize+1), strings.Replace(policy, "runner-qwen", "openai", 1),
		strings.Replace(policy, "1.00", "0.99", 1), strings.Replace(policy, "node", "browser", 1),
		policy + "execution: {backend: github-actions}\n", policy + "reviews: {deep: {enabled: false}}\n",
		strings.Replace(policy, "/src", "/src\n    schedule: {interval: monthly}", 1),
	} {
		if err := os.WriteFile(path, []byte(invalid), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := runInit(t, dir, args...); err == nil || out != "" || strings.Contains(err.Error(), "secret-canary") ||
			readInitFile(t, dir, config.Path) != invalid {
			t.Fatal("mismatched config was accepted, leaked or replaced")
		}
	}
	if err := os.WriteFile(path, []byte(policy), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runInit(t, dir, args[:len(args)-1]...); err == nil {
		t.Fatal("overwrote existing config without -existing")
	}
	if _, err := runInit(t, dir, args...); err != nil || readInitFile(t, dir, config.Path) != policy {
		t.Fatal("matching policy was rejected or modified", err)
	}
	before := readInitFile(t, dir, callerPath)
	if _, err := runInit(t, dir, append(args, "-ref", strings.Repeat("b", 40))...); err == nil ||
		readInitFile(t, dir, callerPath) != before || readInitFile(t, dir, config.Path) != policy {
		t.Fatal("silently replaced existing files")
	}
}

func TestInitReviewRollbackAndSymlinks(t *testing.T) {
	for _, name := range []string{".", ".github", ".github/workflows", config.Path, callerPath, "existing-caller"} {
		t.Run(name, func(t *testing.T) {
			dir, outside := filepath.Join(t.TempDir(), "repo"), t.TempDir()
			path := filepath.Join(dir, name)
			if name == "existing-caller" {
				path = filepath.Join(dir, callerPath)
			}
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				t.Fatal(err)
			}
			if name == "existing-caller" {
				if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Symlink(outside, path); err != nil {
				t.Fatal(err)
			}
			if _, err := runInit(t, dir, "-ref", initPin); err == nil {
				t.Fatal("accepted unsafe location")
			}
			if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
				t.Fatal("wrote outside checkout")
			}
			if name != config.Path {
				if _, err := os.Lstat(filepath.Join(dir, config.Path)); !os.IsNotExist(err) {
					t.Fatal("failed to roll back new policy")
				}
			}
			if name == "existing-caller" && readInitFile(t, dir, callerPath) != "original" {
				t.Fatal("changed existing caller")
			}
		})
	}
}

func TestInitReviewExistingRequiresRegularPolicy(t *testing.T) {
	dir := t.TempDir()
	args := []string{"-ref", initPin, "-existing"}
	if _, err := runInit(t, dir, args...); err == nil {
		t.Fatal("missing policy accepted")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("failed reuse left new directories")
	}
	github := filepath.Join(dir, ".github")
	if err := os.Mkdir(github, 0755); err != nil {
		t.Fatal(err)
	}
	policy := []byte("version: 1\nupdates: [{directory: /}]\nvalidation: {javascript: node}\n")
	if err := os.WriteFile(filepath.Join(github, "other.yml"), policy, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other.yml", filepath.Join(dir, config.Path)); err != nil {
		t.Fatal(err)
	}
	if _, err := runInit(t, dir, args...); err == nil {
		t.Fatal("followed an in-tree policy symlink")
	}
}
