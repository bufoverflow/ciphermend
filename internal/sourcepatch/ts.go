package sourcepatch

import (
	"regexp"
	"strings"

	js "github.com/grafana/sobek/ast"
	"github.com/grafana/sobek/parser"
	"github.com/grafana/sobek/token"
)

// The editable statements are in the common JavaScript subset of TS and
// TSX. Type annotations, JSX, comments, directives and escapes are excluded.
var tsAlphabet = regexp.MustCompile(`^[a-zA-Z0-9_$ \t\n=.,;'"()-]+$`)

func tsName(s string) bool {
	// Protect names in the surrounding typed function, its hex encoder and
	// the JSX component. An inner declaration can capture a later reference.
	switch s {
	case "Array", "ArrayBuffer", "Promise", "render", "Digest", "Badge", "hex", "b":
		return false
	}
	return ValidIdentifier(s)
}

// ValidTSBindings checks the input view and the digest binding retained by
// the original function's output code.
func ValidTSBindings(param, output string) bool {
	return param != output && tsName(param) && tsName(output)
}

// CheckTS accepts a linear chain of immutable bindings ending in a single
// awaited Web Crypto call. Each binding must consume exactly its predecessor.
// The result indicates whether the model took a snapshot of the view.
func CheckTS(body, param, output, algorithm string) (copied bool, err error) {
	if len(body) > MaxBody || !tsAlphabet.MatchString(body) || strings.Count(body, "(") > 32 ||
		!ValidTSBindings(param, output) || (algorithm != "sha256" && algorithm != "sha384" && algorithm != "sha512") {
		return false, errBody
	}
	defer func() {
		if recover() != nil {
			copied, err = false, errBody
		}
	}()
	src := "async function check(" + param + ") {\n" + body + "\n}"
	program, err := parser.ParseFile(nil, "", src, 0, parser.IsModule, parser.WithDisableSourceMaps)
	if err != nil || len(program.Body) != 1 {
		return false, errBody
	}
	fn, ok := program.Body[0].(*js.FunctionDeclaration)
	if !ok || len(fn.Function.Body.List) > 12 {
		return false, errBody
	}
	seen := map[string]bool{param: true}
	current := param
	for i, stmt := range fn.Function.Body.List {
		s, ok := stmt.(*js.LexicalDeclaration)
		if !ok || s.Token != token.CONST || len(s.List) != 1 {
			return false, errBody
		}
		name := nameOf(s.List[0].Target)
		if !tsName(name) || seen[name] {
			return false, errBody
		}
		expr := s.List[0].Initializer
		last := i == len(fn.Function.Body.List)-1
		if last != (name == output) {
			return false, errBody
		}
		if last {
			expr = tsDigestInput(expr, "SHA-"+algorithm[3:])
		}
		if snapshot, ok := expr.(*js.NewExpression); ok {
			if copied || nameOf(snapshot.Callee) != "Uint8Array" || len(snapshot.ArgumentList) != 1 {
				return false, errBody
			}
			copied = true
			expr = snapshot.ArgumentList[0]
		}
		if nameOf(expr) != current {
			return false, errBody
		}
		if last {
			return copied, nil
		}
		seen[name], current = true, name
	}
	return false, errBody
}

func tsDigestInput(expr js.Expression, algorithm string) js.Expression {
	await, ok := expr.(*js.AwaitExpression)
	if !ok {
		return nil
	}
	call, ok := await.Argument.(*js.CallExpression)
	if !ok || len(call.ArgumentList) != 2 || !literal(call.ArgumentList[0], algorithm) {
		return nil
	}
	callee := call.Callee
	for _, property := range [...]string{"digest", "subtle", "crypto"} {
		member, ok := callee.(*js.DotExpression)
		if !ok || member.Identifier.Name.String() != property {
			return nil
		}
		callee = member.Left
	}
	if nameOf(callee) != "globalThis" {
		return nil
	}
	return call.ArgumentList[1]
}
