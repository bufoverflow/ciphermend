package repair

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/impact"
	"github.com/bufoverflow/ciphermend/internal/inventory"
)

const tagRegression = "TestCiphermendRawTag"

func tagTestPath(src string) string {
	return strings.TrimSuffix(src, ".go") + "_ciphermend_test.go"
}

// Inspect regular files without following symlinks or reading past the
// source budget. The opened handle must still identify the inspected file.
func boundedGoSource(root *os.Root, name string, limit int64) ([]byte, bool) {
	fi, err := root.Lstat(name)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > limit {
		return nil, false
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	if opened, err := f.Stat(); err != nil || !os.SameFile(fi, opened) {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(f, fi.Size()+1))
	return data, err == nil && int64(len(data)) == fi.Size()
}

// generateGoTag accepts only a pinned implementation of the existing
// HMAC-SHA-256 API. No import resolution, package loading or Go tools run here.
func generateGoTag(root *os.Root, g Goal, c config.Config, r *inventory.Report, used map[string]bool) (*Candidate, error) {
	test := tagTestPath(g.Path)
	if !g.GoTag() || !g.valid() || !validRecipePaths(Recipe{Path: g.Path, TestPath: test, Regression: tagRegression}) ||
		!c.Includes(g.Path) || !c.Includes(test) || used[g.Path] || used[test] || requiresBinding(r, g.Path) {
		return nil, nil
	}
	for dir := path.Dir(g.Path); dir != "."; dir = path.Dir(dir) {
		if info, err := root.Lstat(dir); err != nil || !info.IsDir() {
			return nil, nil
		}
	}
	if _, err := root.Lstat(test); !errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	data, ok := boundedGoSource(root, g.Path, 16384)
	if !ok || Hash(data) != g.SHA {
		return nil, nil
	}
	site := locateRawTag(data, g)
	if site == nil || g.Kind == GoSourcePatch && !unshadowedTagPackage(root, g, site.pkg) {
		r.Gaps = append(r.Gaps, "Raw tag contract has an unsupported source shape in "+g.Path)
		return nil, nil
	}
	hints, err := impact.Scan(root.Name(), c.Includes)
	if err != nil {
		return nil, err
	}
	finding := inventory.Finding{ID: "generated-" + Hash([]byte(g.Path))[:24], RuleID: "raw-tag-contract", Mechanism: "generated-repair", Scope: "core-library", Path: g.Path,
		Title:       "Return the raw HMAC-SHA-256 tag from " + g.Export,
		Description: "Remove the hexadecimal output conversion while preserving the key, message and HMAC-SHA-256 operation.",
		Evidence:    "Compare the raw tag to RFC 4231 sections 4.2 and 4.3, test cases 1 and 2 (https://www.rfc-editor.org/rfc/rfc4231#section-4.2)."}
	p := &Candidate{
		Goal: &g, Finding: finding,
		Regression: tagRegression, Impact: hints.Assess(0, 0, 0),
		Compatibility: "The output changes from 64 ASCII hex bytes to 32 binary bytes. Update readers of persisted tags first and explicitly hex-encode for text-only callers.",
		Recovery:      "Restore the earlier output contract and its consumers together. Keep the original stored representations until compatibility is verified.",
	}
	if g.Kind == GoSourcePatch {
		// No default replacement exists. Only a checked model body can fill it.
		p.tagSite = site
	} else {
		p.Files, err = site.files(site.typed)
		if err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Only the two fixed RFC 4231 vectors are used as expected values. The
// candidate, its repository and any model input cannot supply the oracle.
const rawTagTest = `package %s

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func %s(t *testing.T) {
	// RFC 4231, test cases 1 and 2.
	for _, v := range []struct {
		key []byte
		message, tag string
	}{
		{bytes.Repeat([]byte{0x0b},20), "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
		{[]byte("Jefe"), "what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
	} {
		want, err := hex.DecodeString(v.tag)
		if err != nil || !bytes.Equal(%s(v.key, []byte(v.message)), want) {
			t.Fatal("expected the raw RFC 4231 HMAC-SHA-256 tag")
		}
	}
}
`

func tagIdentifier(x ast.Expr) string {
	if id, ok := x.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func byteSlice(x ast.Expr) bool {
	a, ok := x.(*ast.ArrayType)
	return ok && a.Len == nil && tagIdentifier(a.Elt) == "byte"
}

func tagSelector(x ast.Expr, receiver, method string) bool {
	s, ok := x.(*ast.SelectorExpr)
	return ok && tagIdentifier(s.X) == receiver && s.Sel.Name == method
}

func tagCall(x ast.Expr, receiver, method string, argc int) *ast.CallExpr {
	c, ok := x.(*ast.CallExpr)
	if !ok || c.Ellipsis.IsValid() || len(c.Args) != argc || !tagSelector(c.Fun, receiver, method) {
		return nil
	}
	return c
}

// Match the complete function, including the constructor and Write argument.
// Disjoint bindings rule out shadowing within this restricted grammar.
func tagReturn(fn *ast.FuncDecl, imports map[string]string, names map[string]bool) (*ast.CallExpr, *ast.CallExpr) {
	if fn.Recv != nil || fn.Body == nil || fn.Type.TypeParams != nil || len(fn.Body.List) != 3 || fn.Type.Results == nil ||
		len(fn.Type.Results.List) != 1 || len(fn.Type.Results.List[0].Names) != 0 || !byteSlice(fn.Type.Results.List[0].Type) {
		return nil, nil
	}
	var params []string
	for _, field := range fn.Type.Params.List {
		if !byteSlice(field.Type) || len(field.Names) == 0 {
			return nil, nil
		}
		for _, id := range field.Names {
			if names[id.Name] {
				return nil, nil
			}
			names[id.Name] = true
			params = append(params, id.Name)
		}
	}
	if len(params) != 2 {
		return nil, nil
	}
	assign, ok := fn.Body.List[0].(*ast.AssignStmt)
	if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return nil, nil
	}
	mac := tagIdentifier(assign.Lhs[0])
	init := tagCall(assign.Rhs[0], imports["crypto/hmac"], "New", 2)
	if names[mac] || init == nil || !tagSelector(init.Args[0], imports["crypto/sha256"], "New") || tagIdentifier(init.Args[1]) != params[0] {
		return nil, nil
	}
	write, ok := fn.Body.List[1].(*ast.ExprStmt)
	if !ok {
		return nil, nil
	}
	w := tagCall(write.X, mac, "Write", 1)
	if w == nil || tagIdentifier(w.Args[0]) != params[1] {
		return nil, nil
	}
	ret, ok := fn.Body.List[2].(*ast.ReturnStmt)
	if !ok || len(ret.Results) != 1 {
		return nil, nil
	}
	conv, ok := ret.Results[0].(*ast.CallExpr)
	if !ok || conv.Ellipsis.IsValid() || !byteSlice(conv.Fun) || len(conv.Args) != 1 {
		return nil, nil
	}
	enc := tagCall(conv.Args[0], imports["encoding/hex"], "EncodeToString", 1)
	if enc == nil {
		return nil, nil
	}
	sum := tagCall(enc.Args[0], mac, "Sum", 1)
	if sum == nil || tagIdentifier(sum.Args[0]) != "nil" {
		return nil, nil
	}
	return conv, sum
}

// Both modes require the same pinned baseline. Only the source mode owns
// the entire body, so it also rejects comments inside the replacement span.
func locateRawTag(src []byte, goal Goal) *goTagSite {
	export := goal.Export
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, "", src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil || !token.IsExported(export) || file.Name.Name == "_" || !identifier.MatchString(file.Name.Name) || len(file.Imports) != 3 {
		return nil
	}
	imports := map[string]string{}
	names := map[string]bool{"": true, "_": true, ".": true, "byte": true, "nil": true, export: true}
	var drop ast.Node
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok != token.IMPORT {
				return nil
			}
			for _, spec := range d.Specs {
				imp := spec.(*ast.ImportSpec)
				p := strings.Trim(imp.Path.Value, "\"")
				if p != "crypto/hmac" && p != "crypto/sha256" && p != "encoding/hex" || imports[p] != "" {
					return nil
				}
				alias := path.Base(p)
				if imp.Name != nil {
					alias = imp.Name.Name
				}
				if names[alias] {
					return nil
				}
				imports[p], names[alias] = alias, true
				if p == "encoding/hex" {
					drop = imp
					if len(d.Specs) == 1 {
						drop = d
					}
				}
			}
		case *ast.FuncDecl:
			if fn != nil || d.Name.Name != export {
				return nil
			}
			fn = d
		default:
			return nil
		}
	}
	if fn == nil || drop == nil || drop.End() >= fn.Pos() {
		return nil
	}
	conv, sum := tagReturn(fn, imports, names)
	if sum == nil {
		return nil
	}
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if goal.Kind == GoSourcePatch && comment.Pos() > fn.Body.Lbrace && comment.Pos() < fn.Body.Rbrace {
				return nil
			}
			if strings.HasPrefix(comment.Text, "//go:") || strings.HasPrefix(comment.Text, "//line ") || strings.HasPrefix(comment.Text, "/*line ") ||
				strings.HasPrefix(comment.Text, "// +build") || comment.Pos() >= drop.Pos() && comment.Pos() < drop.End() ||
				comment.Pos() >= conv.Pos() && comment.Pos() < conv.End() && (comment.Pos() < sum.Pos() || comment.Pos() >= sum.End()) {
				return nil
			}
		}
	}
	offset := func(pos token.Pos) int { return set.PositionFor(pos, false).Offset }
	start, end := offset(drop.Pos()), offset(drop.End())
	left := bytes.LastIndexByte(src[:start], '\n') + 1
	if right := bytes.IndexByte(src[end:], '\n'); right >= 0 && len(bytes.TrimSpace(src[left:start])) == 0 && len(bytes.TrimSpace(src[end:end+right])) == 0 {
		start, end = left, end+right+1
	} else if end < len(src) && src[end] == ';' {
		end++
	}
	site := &goTagSite{goal: goal, pkg: file.Name.Name}
	if goal.Kind == GoSourcePatch {
		site.hmacAlias, site.shaAlias = imports["crypto/hmac"], imports["crypto/sha256"]
		params := fn.Type.Params.List
		site.key = params[0].Names[0].Name
		last := params[len(params)-1]
		site.message = last.Names[len(last.Names)-1].Name
		if !site.validBindings() {
			return nil
		}
		site.prefix = string(src[:start]) + string(src[end:offset(fn.Body.Lbrace)+1])
		site.suffix = string(src[offset(fn.Body.Rbrace):])
	} else {
		site.typed = bytes.Join([][]byte{src[:start], src[end:offset(conv.Pos())], src[offset(sum.Pos()):offset(sum.End())], src[offset(conv.End()):]}, nil)
	}
	return site
}

func (s *goTagSite) files(patch []byte) (map[string][]byte, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "", patch, parser.SkipObjectResolution)
	if err != nil || file.Name.Name != s.pkg || len(file.Imports) != 2 {
		return nil, invalidGoal
	}
	regression, err := format.Source([]byte(fmt.Sprintf(rawTagTest, s.pkg, tagRegression, s.goal.Export)))
	if err != nil {
		return nil, invalidGoal
	}
	return map[string][]byte{s.goal.Path: patch, tagTestPath(s.goal.Path): regression}, nil
}
