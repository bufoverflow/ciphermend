package repair_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

func TestDiscoverDigestGoalsPreservesInterface(t *testing.T) {
	example, err := os.ReadFile("../../examples/generation/checksum.mjs")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		src, export, algorithm, encoding string
		requireModel                     bool
	}{
		{digestModule, "digest", "sha256", "hex", false},
		{"// use hex instead\n" + string(example), "checksum", "sha384", "base64url", true},
		{strings.NewReplacer("sha256", "sha512", "hex", "base64").Replace(digestModule), "digest", "sha512", "base64", true},
	} {
		t.Run(tc.algorithm, func(t *testing.T) {
			root, c, r, want := digestGoal(t, tc.src)
			want.Kind, want.RequireModel = "digest-patch", tc.requireModel
			want.Export, want.Algorithm, want.Encoding = tc.export, tc.algorithm, tc.encoding
			got, err := repair.DiscoverDigestGoals(root, c, &r, tc.requireModel)
			if err != nil || !slices.Equal(got, []repair.Goal{want}) {
				t.Fatalf("discovery = %+v, %v against inventory %+v", got, err, r.Uses)
			}
			plans, err := repair.Generate(root, c, &r, nil, got)
			if err != nil || len(plans) != 1 || plans[0].Regression != "TestDigestContract" ||
				*plans[0].Goal != want || plans[0].SourcePatch() || len(plans[0].Files) != 2 {
				t.Fatalf("invalid generated contract: %+v, %v", plans, err)
			}
			if err := os.WriteFile(filepath.Join(root, want.Path), []byte(tc.src+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if stale, err := repair.Generate(root, c, &r, nil, got); err != nil || len(stale) != 0 {
				t.Fatal("accepted a discovered goal after the file changed", err)
			}
		})
	}
}

func TestDiscoverDigestGoalsRequiresExactMatch(t *testing.T) {
	for name, src := range map[string]string{
		"already correct":     strings.Replace(digestModule, "data.buffer", "data", 1),
		"unknown encoding":    strings.Replace(digestModule, "'hex'", "format", 1),
		"unsupported digest":  strings.Replace(digestModule, "sha256", "sha1", 1),
		"wrong import":        strings.Replace(digestModule, "node:crypto", "./crypto.mjs", 1),
		"shadow constructor":  strings.ReplaceAll(digestModule, "data", "createHash"),
		"side effect":         strings.Replace(digestModule, "return ", "check(); return ", 1),
		"extra export":        digestModule + "export const id = 42\n",
		"oversized":           digestModule + "//" + strings.Repeat("x", 16384),
		"untrusted directive": "// ciphermend: digest-patch sha256 hex\nexport function digest(data) {return 1}\n",
	} {
		t.Run(name, func(t *testing.T) {
			root, c, r, _ := digestGoal(t, src)
			requireNoDigestGoals(t, root, c, &r)
		})
	}
}

func requireNoDigestGoals(t *testing.T, root string, c config.Config, r *inventory.Report) {
	t.Helper()
	if got, err := repair.DiscoverDigestGoals(root, c, r, true); err != nil || len(got) != 0 {
		t.Fatalf("unexpected discovery: %+v, %v", got, err)
	}
}

func TestDiscoverDigestGoalsHonorsPolicyAndInventory(t *testing.T) {
	for name, change := range map[string]func(*config.Config, *inventory.Report){
		"wrong runtime":   func(c *config.Config, _ *inventory.Report) { c.Validation.JavaScript = "browser" },
		"wrong profile":   func(c *config.Config, _ *inventory.Report) { c.Validation.Profile = "go" },
		"source excluded": func(c *config.Config, _ *inventory.Report) { c.Scope.Exclude = []string{"digest.mjs"} },
		"test excluded":   func(c *config.Config, _ *inventory.Report) { c.Scope.Exclude = []string{"*.ciphermend.mjs"} },
		"ignored rule": func(c *config.Config, _ *inventory.Report) {
			c.Ignore = []config.Ignore{{RuleID: "digest-contract", Reason: "intentional"}}
		},
		"ignored algorithm": func(c *config.Config, _ *inventory.Report) {
			c.Updates = []config.Update{{Directory: "/", Ignore: []config.UpdateIgnore{{Algorithm: "SHA-256", Reason: "intentional"}}}}
		},
		"registry binding": func(_ *config.Config, r *inventory.Report) {
			r.Decisions = []inventory.Decision{{Path: "digest.mjs", State: "confirmed"}}
		},
		"no use":          func(_ *config.Config, r *inventory.Report) { r.Uses = nil },
		"ambiguous":       func(_ *config.Config, r *inventory.Report) { r.Uses = append(r.Uses, r.Uses[0]) },
		"wrong export":    func(_ *config.Config, r *inventory.Report) { r.Uses[0].Consumer = "other" },
		"wrong algorithm": func(_ *config.Config, r *inventory.Report) { r.Uses[0].Algorithm = "SHA-512" },
		"wrong provider":  func(_ *config.Config, r *inventory.Report) { r.Uses[0].Provider = "Web Crypto" },
		"path traversal":  func(_ *config.Config, r *inventory.Report) { r.Uses[0].Path = "unsafe/../digest.mjs" },
	} {
		t.Run(name, func(t *testing.T) {
			root, c, r, _ := digestGoal(t, digestModule)
			change(&c, &r)
			requireNoDigestGoals(t, root, c, &r)
		})
	}
}

func TestDiscoverDigestGoalsRejectsLinksAndTestCollisions(t *testing.T) {
	root, c, r, _ := digestGoal(t, digestModule)
	for _, item := range []struct {
		link, target, source string
	}{
		{"file.mjs", "digest.mjs", "file.mjs"},
		{"dir", ".", "dir/digest.mjs"},
		{"digest.ciphermend.mjs", "missing", "digest.mjs"},
	} {
		if err := os.Symlink(item.target, filepath.Join(root, item.link)); err != nil {
			t.Fatal(err)
		}
		r.Uses[0].Path = item.source
		requireNoDigestGoals(t, root, c, &r)
	}
}

func TestDiscoverDigestGoalsDeterministicLimit(t *testing.T) {
	root := t.TempDir()
	for i := range 17 {
		p := filepath.Join(root, fmt.Sprintf("digest-%02d.mjs", i))
		if err := os.WriteFile(p, []byte(digestModule), 0600); err != nil {
			t.Fatal(err)
		}
	}
	c := config.Defaults()
	c.Validation.JavaScript = "node"
	r, err := inventory.Scan(t.Context(), root, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(r.Uses)
	before := len(r.Gaps)
	goals, err := repair.DiscoverDigestGoals(root, c, &r, false)
	if err != nil || len(goals) != 16 || len(r.Gaps) != before+1 {
		t.Fatal("unreported truncation or goal count", len(goals), err, r.Gaps)
	}
	for i, g := range goals {
		if g.Path != fmt.Sprintf("digest-%02d.mjs", i) {
			t.Fatal("unexpected goal ordering", goals)
		}
	}
	b, err := json.Marshal(goals)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repair.LoadGoals(b); err != nil {
		t.Fatal(err)
	}
}
