// Package sourcepatch checks untrusted JavaScript digest function bodies.
// It does not execute, format or rewrite the proposed source.
package sourcepatch

import (
	"errors"
	"regexp"
	"strings"

	js "github.com/grafana/sobek/ast"
	"github.com/grafana/sobek/parser"
	"github.com/grafana/sobek/token"
)

// MaxBody bounds the number of bytes supplied to the JavaScript parser.
const MaxBody = 1024

var (
	errBody    = errors.New("source body outside the approved digest contract")
	identifier = regexp.MustCompile(`^[a-zA-Z_$][a-zA-Z0-9_$]{0,79}$`)
	// Exclude braces, comments, escapes, computed properties, template
	// strings and non-ASCII text before the parser sees the source.
	alphabet = regexp.MustCompile(`^[a-zA-Z0-9_$ \t\r\n=.,;'"()]+$`)
)

// ValidIdentifier validates a single binding at the source/context boundary.
func ValidIdentifier(s string) bool {
	if len(s) > 80 || !identifier.MatchString(s) {
		return false
	}
	if keyword, _ := token.IsKeyword(s); keyword != 0 {
		return false
	}
	switch s {
	case "arguments", "eval", "await", "yield", "undefined", "NaN", "Infinity",
		"Uint8Array", "constructor", "__proto__", "prototype", "global", "globalThis",
		"window", "self", "require", "module", "exports", "process", "Buffer",
		"Function", "Object", "Reflect", "Proxy", "console", "fetch":
		return false
	}
	return true
}

// Check validates a body inside an operator-approved function with one
// Uint8Array parameter and a named node:crypto createHash import. The caller
// must verify those bindings in the pinned module. copied reports whether
// the bytes sent to update are a new snapshot of the input.
func Check(body, factory, param, algorithm, encoding string) (copied bool, err error) {
	if len(body) > MaxBody || !alphabet.MatchString(body) || strings.Count(body, "(") > 32 ||
		!ValidIdentifier(factory) || !ValidIdentifier(param) || factory == param ||
		(algorithm != "sha256" && algorithm != "sha384" && algorithm != "sha512") ||
		(encoding != "hex" && encoding != "base64" && encoding != "base64url") {
		return false, errBody
	}
	// Fail closed on parser panics as well as syntax errors. Never put parser
	// diagnostics or arbitrary model output into controller logs.
	defer func() {
		if recover() != nil {
			copied, err = false, errBody
		}
	}()
	src := "function check(" + param + ") {\n" + body + "\n}"
	program, err := parser.ParseFile(nil, "", src, 0, parser.IsModule, parser.WithDisableSourceMaps)
	if err != nil || len(program.Body) != 1 {
		return false, errBody
	}
	fn, ok := program.Body[0].(*js.FunctionDeclaration)
	if !ok || len(fn.Function.Body.List) > 12 {
		return false, errBody
	}
	c := checker{
		factory: factory, algorithm: algorithm, encoding: encoding,
		names: map[string]value{param: view}, unused: make(map[string]bool),
	}
	for i, stmt := range fn.Function.Body.List {
		switch s := stmt.(type) {
		case *js.LexicalDeclaration:
			if s.Token != token.CONST || len(s.List) != 1 {
				return false, errBody
			}
			name := nameOf(s.List[0].Target)
			if !ValidIdentifier(name) || name == factory || c.names[name] != invalid {
				return false, errBody
			}
			v := c.expression(s.List[0].Initializer)
			if v == invalid {
				return false, errBody
			}
			c.names[name], c.unused[name] = v, true
		case *js.ExpressionStatement:
			// The sole permitted effect is updating an existing hash.
			if c.stage != created {
				return false, errBody
			}
			if c.expression(s.Expression) != hash || c.stage != updated {
				return false, errBody
			}
		case *js.ReturnStatement:
			if i != len(fn.Function.Body.List)-1 || c.expression(s.Argument) != result ||
				c.stage != finished || len(c.unused) != 0 {
				return false, errBody
			}
			return c.copied, nil
		default:
			return false, errBody
		}
	}
	return false, errBody
}

type value uint8

const (
	invalid value = iota
	view
	snapshot
	hash
	result
)

type stage uint8

const (
	initial stage = iota
	created
	updated
	finished
)

// All hash aliases refer to the same object. Track its state separately
// from local names to prevent duplicate updates or finalization via aliases.
type checker struct {
	factory, algorithm, encoding string
	names                        map[string]value
	unused                       map[string]bool
	stage                        stage
	copied                       bool
}

func nameOf(e js.Expression) string {
	if id, ok := e.(*js.Identifier); ok {
		return id.Name.String()
	}
	return ""
}

func literal(e js.Expression, want string) bool {
	s, ok := e.(*js.StringLiteral)
	return ok && s.Value.String() == want
}

func (c *checker) expression(e js.Expression) value {
	switch x := e.(type) {
	case *js.Identifier:
		name := x.Name.String()
		delete(c.unused, name)
		return c.names[name]
	case *js.NewExpression:
		if nameOf(x.Callee) == "Uint8Array" {
			return c.array(x.ArgumentList)
		}
	case *js.CallExpression:
		if len(x.ArgumentList) != 1 {
			return invalid
		}
		arg := x.ArgumentList[0]
		if nameOf(x.Callee) == c.factory && c.stage == initial && literal(arg, c.algorithm) {
			c.stage = created
			return hash
		}
		method, ok := x.Callee.(*js.DotExpression)
		if !ok || c.expression(method.Left) != hash {
			return invalid
		}
		switch method.Identifier.Name.String() {
		case "update":
			if c.stage == created {
				v := c.expression(arg)
				if v == view || v == snapshot {
					c.copied, c.stage = v == snapshot, updated
					return hash
				}
			}
		case "digest":
			if c.stage == updated && literal(arg, c.encoding) {
				c.stage = finished
				return result
			}
		}
	}
	return invalid
}

func (c *checker) array(args []js.Expression) value {
	if len(args) == 1 && c.expression(args[0]) == view {
		return snapshot
	}
	if len(args) != 3 {
		return invalid
	}
	// A zero-copy view must use the exact offset and byte length from
	// the same approved view. The backing ArrayBuffer alone is never safe.
	var name string
	for i, prop := range [...]string{"buffer", "byteOffset", "byteLength"} {
		member, ok := args[i].(*js.DotExpression)
		if !ok || member.Identifier.Name.String() != prop {
			return invalid
		}
		id := nameOf(member.Left)
		if id == "" || i > 0 && id != name {
			return invalid
		}
		name = id
	}
	if v := c.names[name]; v == view || v == snapshot {
		delete(c.unused, name)
		return v
	}
	return invalid
}
