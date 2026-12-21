package repair_test

import (
	"bytes"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

const goTagFile = `package tags

import auth "crypto/hmac"
import hashfn "crypto/sha256"
import repr "encoding/hex"

// AuthTag returns raw bytes. Private detail stays in this file.
func AuthTag(k []byte, data []byte) []byte {
	h := auth.New(hashfn.New, k)
	h.Write(data)
	return []byte(repr.EncodeToString(h.Sum(nil)))
}
// preserve this comment
`

func TestGoSourceBoundaries(t *testing.T) {
	root, g := aliasGoal(t, goTagFile)
	typed := g
	g.Kind = repair.GoSourcePatch
	c := config.Defaults()
	scan := func(goals ...repair.Goal) []repair.Candidate {
		t.Helper()
		plans, err := repair.Generate(root, c, &inventory.Report{}, nil, goals)
		if err != nil {
			t.Fatal(err)
		}
		return plans
	}
	plans := scan(g, g, typed)
	if len(plans) != 1 || !plans[0].SourcePatch() || plans[0].Files != nil {
		t.Fatal("unfilled goal did not reserve both files")
	}
	p := plans[0]
	if _, err := p.WithProgram("RAW|HMAC-SHA256"); err == nil {
		t.Fatal("source goal accepted typed fallback")
	}
	expected := map[string]string{"task": "go-source-patch", "algorithm": "hmac-sha256", "encoding": "raw", "input": "bytes",
		"hmac_alias": "auth", "sha_alias": "hashfn", "key_param": "k", "message_param": "data"}
	if !maps.Equal(p.ModelMetadata(), expected) {
		t.Fatal("unexpected context")
	}
	const body = "writer:=auth.New(hashfn.New,k)\nwriter.Write(data)\nanswer:=writer.Sum(nil)\nreturn answer"
	edit, review, err := p.WithSource(body)
	if err != nil || review != "RAW|HMAC-SHA256" {
		t.Fatal("invalid checked data flow", err)
	}
	want := strings.Replace(goTagFile, "import repr \"encoding/hex\"\n", "", 1)
	want = want[:strings.Index(want, "{")+1] + "\n\twriter := auth.New(hashfn.New, k)\n\twriter.Write(data)\n\tanswer := writer.Sum(nil)\n\treturn answer\n" + want[strings.Index(want, "}"):]
	if string(edit.Files[g.Path]) != want || len(edit.Files) != 2 {
		t.Fatal("changed surrounding bytes or replaced the proposed code")
	}
	typedPlan := scan(typed)[0]
	test := "tags/tag_ciphermend_test.go"
	if !bytes.Contains(edit.Files[test], []byte("AuthTag(v.key,")) || !bytes.Equal(edit.Files[test], typedPlan.Files[test]) {
		t.Fatal("model changed independent tests")
	}
	if _, _, err := typedPlan.WithSource(body); err == nil {
		t.Fatal("typed goal accepted model code")
	}
	if _, _, err := edit.WithSource(body); err == nil {
		t.Fatal("edited a checked proposal again")
	}
	if original, err := os.ReadFile(filepath.Join(root, g.Path)); err != nil || string(original) != goTagFile {
		t.Fatal("changed checkout during planning")
	}
	mutated := p
	other := g
	other.Path = "different.go"
	mutated.Goal = &other
	if mutated.ModelMetadata() != nil {
		t.Fatal("unbound metadata")
	}
	if _, _, err := mutated.WithSource(body); err == nil {
		t.Fatal("rebound site")
	}
	g.RequireModel = false
	if _, err := repair.Generate(root, c, &inventory.Report{}, nil, []repair.Goal{g}); err == nil {
		t.Fatal("missing opt-in")
	}
}

func TestGoSourceRejectsUntrustedScope(t *testing.T) {
	for name, change := range map[string][2]string{
		"comment":              {"h.Write(data)", "h.Write(data) // keep me"},
		"directive":            {"package tags", "//go:build linux\npackage tags"},
		"redirected import":    {"crypto/hmac", "local/auth"},
		"reserved alias":       {"hashfn", "nil"},
		"wrong input":          {"h.Write(data)", "h.Write(k)"},
		"shadow":               {"h :=", "auth :="},
		"additional operation": {"h.Write(data)", "h.Write(data); h.Write(data)"},
		"extra code":           {"// preserve this comment", "func init() {}"},
	} {
		t.Run(name, func(t *testing.T) {
			root, g := aliasGoal(t, strings.ReplaceAll(goTagFile, change[0], change[1]))
			g.Kind = repair.GoSourcePatch
			plans, err := repair.Generate(root, config.Defaults(), &inventory.Report{}, nil, []repair.Goal{g})
			if err != nil || len(plans) > 0 {
				t.Fatal("unauthorized shape became a plan", err)
			}
		})
	}
}

func TestGoSourceSiblingDeclarations(t *testing.T) {
	for _, tc := range []struct {
		src     string
		allowed bool
	}{
		{"package tags\nfunc unrelated() {}", true},
		{"package tags\nvar nil = []byte{1}", false},
		{"package tags\ntype byte = int", false},
		{"package tags\nfunc AuthTag() {}", false},
		{"package tags\nfunc TestCiphermendRawTag() {}", false},
		{"//go:build windows\npackage tags\nfunc nil() {}", false},
		{"package tags\nfunc incomplete(", false},
		{"package tags\n//" + strings.Repeat("x", 1<<20), false},
		{"symlink", false},
	} {
		root, g := aliasGoal(t, goTagFile)
		g.Kind = repair.GoSourcePatch
		name := filepath.Join(root, "tags", "sibling_test.go")
		if tc.src == "symlink" {
			if err := os.Symlink("tag.go", name); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(name, []byte(tc.src), 0600); err != nil {
			t.Fatal(err)
		}
		plans, err := repair.Generate(root, config.Defaults(), &inventory.Report{}, nil, []repair.Goal{g})
		if err != nil || (len(plans) == 1) != tc.allowed {
			t.Fatalf("sibling %q, accepted %t: %v", tc.src[:min(50, len(tc.src))], len(plans) == 1, err)
		}
	}
}
