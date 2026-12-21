package sourcepatch

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"regexp"
)

var (
	errGoBody = errors.New("source body outside the approved Go tag contract")
	goBinding = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,79}$`)
	// No braces, comments, quotes, compiler directives, escape sequences,
	// non-ASCII characters or indexing can reach the parser.
	goAlphabet = regexp.MustCompile(`^[A-Za-z0-9_ \t\n=.,:;()]+$`)
)

func validGoName(name string) bool {
	return len(name) <= 80 && goBinding.MatchString(name) && name != "_" &&
		name != "init" && token.Lookup(name) == token.IDENT && types.Universe.Lookup(name) == nil
}

// ValidGoBindings checks the two import aliases and the two parameter names
// before they enter a model request or are used to interpret a proposal.
func ValidGoBindings(hmacAlias, shaAlias, keyParam, messageParam string) bool {
	seen := make(map[string]bool, 4)
	for _, name := range []string{hmacAlias, shaAlias, keyParam, messageParam} {
		if !validGoName(name) || seen[name] {
			return false
		}
		seen[name] = true
	}
	return true
}

// CheckGo accepts only unmodified data flow from the key and message to a
// single HMAC-SHA-256 tag. The caller must establish the exact standard-library
// imports, byte-slice signature and bindings in the pinned source.
func CheckGo(body, hmacAlias, shaAlias, keyParam, messageParam string) (err error) {
	if len(body) > MaxBody || !goAlphabet.MatchString(body) ||
		!ValidGoBindings(hmacAlias, shaAlias, keyParam, messageParam) {
		return errGoBody
	}
	// Do not expose source fragments through diagnostics or panic values.
	defer func() {
		if recover() != nil {
			err = errGoBody
		}
	}()
	src := "package p\nfunc check() {\n" + body + "\n}"
	file, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
	if err != nil || len(file.Decls) != 1 {
		return errGoBody
	}
	fn, ok := file.Decls[0].(*ast.FuncDecl)
	if !ok || fn.Body == nil || len(fn.Body.List) > 12 {
		return errGoBody
	}
	c := goChecker{
		hmac: hmacAlias, sha: shaAlias,
		names:  map[string]goValue{keyParam: goKey, messageParam: goMessage},
		unused: make(map[string]bool),
	}
	for i, stmt := range fn.Body.List {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			if !c.assign(s) {
				return errGoBody
			}
		case *ast.ExprStmt:
			if !c.write(s.X) {
				return errGoBody
			}
		case *ast.ReturnStmt:
			if i != len(fn.Body.List)-1 || len(s.Results) != 1 ||
				c.value(s.Results[0]) != goTag || len(c.unused) != 0 {
				return errGoBody
			}
			return nil
		default:
			return errGoBody
		}
	}
	return errGoBody
}

type goValue uint8

const (
	goInvalid goValue = iota
	goKey
	goMessage
	goMAC
	goTag
)

type goPhase uint8

const (
	goEmpty goPhase = iota
	goCreated
	goWritten
	goSummed
)

// Every MAC alias refers to the same object. All aliases therefore share one
// phase, so an alias cannot write twice, finalize early or reuse a prior tag.
type goChecker struct {
	hmac, sha string
	names     map[string]goValue
	unused    map[string]bool
	phase     goPhase
}

func goName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func (c *goChecker) read(e ast.Expr) goValue {
	name := goName(e)
	delete(c.unused, name)
	return c.names[name]
}

func (c *goChecker) assign(s *ast.AssignStmt) bool {
	if len(s.Rhs) != 1 {
		return false
	}
	// hash.Hash.Write always returns the entire length and a nil error.
	// Explicitly discarding both is equivalent to the statement form.
	if s.Tok == token.ASSIGN {
		return len(s.Lhs) == 2 && goName(s.Lhs[0]) == "_" && goName(s.Lhs[1]) == "_" && c.write(s.Rhs[0])
	}
	if s.Tok != token.DEFINE || len(s.Lhs) != 1 {
		return false
	}
	name := goName(s.Lhs[0])
	if !validGoName(name) || name == c.hmac || name == c.sha || c.names[name] != goInvalid {
		return false
	}
	value := c.value(s.Rhs[0])
	if value == goInvalid {
		return false
	}
	c.names[name], c.unused[name] = value, true
	return true
}

func (c *goChecker) write(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok || c.phase != goCreated || call.Ellipsis.IsValid() || len(call.Args) != 1 {
		return false
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || method.Sel.Name != "Write" || c.read(method.X) != goMAC || c.read(call.Args[0]) != goMessage {
		return false
	}
	c.phase = goWritten
	return true
}

func (c *goChecker) value(e ast.Expr) goValue {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return c.read(e)
	}
	method, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || call.Ellipsis.IsValid() {
		return goInvalid
	}
	switch method.Sel.Name {
	case "New":
		if c.phase != goEmpty || goName(method.X) != c.hmac || len(call.Args) != 2 {
			return goInvalid
		}
		factory, ok := call.Args[0].(*ast.SelectorExpr)
		if !ok || goName(factory.X) != c.sha || factory.Sel.Name != "New" || c.read(call.Args[1]) != goKey {
			return goInvalid
		}
		c.phase = goCreated
		return goMAC
	case "Sum":
		if c.phase == goWritten && c.read(method.X) == goMAC &&
			len(call.Args) == 1 && goName(call.Args[0]) == "nil" {
			c.phase = goSummed
			return goTag
		}
	}
	return goInvalid
}
