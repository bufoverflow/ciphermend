package repair

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/sourcepatch"
)

// Each site has either a typed repair or a source editing boundary. These
// fields are private so no file bytes can leak into the controller's status.
type goTagSite struct {
	goal                              Goal
	pkg                               string
	typed                             []byte
	prefix, suffix                    string
	hmacAlias, shaAlias, key, message string
}

func (s *goTagSite) validBindings() bool {
	return sourcepatch.ValidGoBindings(s.hmacAlias, s.shaAlias, s.key, s.message)
}

func (p Candidate) withGoSource(body string) (Candidate, string, error) {
	s, g := p.tagSite, p.Goal
	if s == nil || g == nil || *g != s.goal || g.Kind != GoSourcePatch || !g.valid() ||
		s.typed != nil || p.Files != nil || p.Private || p.Runtime != "" || p.TestPath != "" ||
		p.Finding.Scope != "core-library" || p.Finding.Path != g.Path || p.Regression != tagRegression {
		return Candidate{}, "", invalidGoal
	}
	if sourcepatch.CheckGo(body, s.hmacAlias, s.shaAlias, s.key, s.message) != nil {
		return Candidate{}, "", invalidGoal
	}
	// Format only the checked statements. Preserve every byte outside the
	// authorized body and the import removed by the controller.
	formatted, err := format.Source([]byte("func f() {\n" + body + "\n}"))
	if err != nil {
		return Candidate{}, "", invalidGoal
	}
	left, right := bytes.IndexByte(formatted, '{'), bytes.LastIndexByte(formatted, '}')
	if left < 0 || right <= left {
		return Candidate{}, "", invalidGoal
	}
	inner := string(formatted[left+1 : right])
	if sourcepatch.CheckGo(inner, s.hmacAlias, s.shaAlias, s.key, s.message) != nil {
		return Candidate{}, "", invalidGoal
	}
	p.Files, err = s.files([]byte(s.prefix + inner + s.suffix))
	if err != nil {
		return Candidate{}, "", err
	}
	p.sourceFilesDigest = Digest(p.Files)
	return p, "RAW|HMAC-SHA256", nil
}

// A package-level name in another file can change what byte or nil means
// even in a pinned function. Include test files and build-tag variants in
// the check, without invoking go list or loading repository dependencies.
func unshadowedTagPackage(root *os.Root, g Goal, pkg string) bool {
	dir := path.Dir(g.Path)
	d, err := root.Open(dir)
	if err != nil {
		return false
	}
	defer d.Close()
	entries, err := d.ReadDir(4097)
	if err != nil && err != io.EOF || len(entries) > 4096 {
		return false
	}
	const maxFile = 1 << 20
	remaining := 8 << 20
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".go") || name == path.Base(g.Path) {
			continue
		}
		data, ok := boundedGoSource(root, path.Join(dir, name), int64(min(remaining, maxFile)))
		if !ok {
			return false
		}
		remaining -= len(data)
		file, err := parser.ParseFile(token.NewFileSet(), "", data, parser.SkipObjectResolution)
		if err != nil {
			return false
		}
		if file.Name.Name != pkg {
			continue
		}
		for _, decl := range file.Decls {
			if unsafeTagBinding(decl, g.Export) {
				return false
			}
		}
	}
	return true
}

func unsafeTagBinding(decl ast.Decl, export string) bool {
	reserved := func(id *ast.Ident) bool {
		return id.Name == "byte" || id.Name == "nil" || id.Name == export || id.Name == tagRegression
	}
	switch d := decl.(type) {
	case *ast.FuncDecl:
		return d.Recv == nil && reserved(d.Name)
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				if reserved(s.Name) {
					return true
				}
			case *ast.ValueSpec:
				for _, id := range s.Names {
					if reserved(id) {
						return true
					}
				}
			}
		}
	}
	return false
}
