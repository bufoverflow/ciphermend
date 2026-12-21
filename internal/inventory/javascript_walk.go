package inventory

import (
	"context"
	"reflect"

	js "github.com/grafana/sobek/ast"
	"github.com/grafana/sobek/token"
)

type jsCall struct {
	scope *jsScope
	call  *js.CallExpression
}
type jsWrite struct {
	scope  *jsScope
	target js.Expression
}
type jsScan struct {
	ctx          context.Context
	calls        []jsCall
	writes       []jsWrite
	depth, nodes int
	stopped      bool
	inline       bool
}

// Visit the bound identifiers, including those whose origin is unknown.
// Empty path components deliberately stop resolution for rest and defaults.
func jsPattern(e js.Expression, path []string, visit func(string, []string)) {
	switch x := e.(type) {
	case *js.Identifier:
		visit(x.Name.String(), path)
	case *js.ObjectPattern:
		for _, p := range x.Properties {
			switch v := p.(type) {
			case *js.PropertyKeyed:
				jsPattern(v.Value, append(path, jsKey(v.Key, v.Computed)), visit)
			case *js.PropertyShort:
				key := v.Name.Name.String()
				if v.Initializer != nil {
					key = ""
				}
				visit(v.Name.Name.String(), append(path, key))
			}
		}
		jsPattern(x.Rest, append(path, ""), visit)
	case *js.ArrayPattern:
		for _, elem := range x.Elements {
			jsPattern(elem, append(path, ""), visit)
		}
		jsPattern(x.Rest, append(path, ""), visit)
	case *js.AssignExpression:
		jsPattern(x.Left, append(path, ""), visit)
	case *js.DotExpression:
		jsPattern(x.Left, path, visit)
	case *js.BracketExpression:
		jsPattern(x.Left, path, visit)
	}
}

func (s *jsScope) bind(target js.Expression, from *jsScope, init js.Expression) {
	jsPattern(target, nil, func(name string, path []string) {
		s.define(name, jsBinding{scope: from, init: init, path: append([]string(nil), path...)})
	})
}

func (s *jsScope) invalidate(target js.Expression) {
	jsPattern(target, nil, func(name string, _ []string) {
		if b := s.lookup(name); b != nil {
			*b = jsBinding{}
		}
	})
}

func (v *jsScan) declarations(s, owner *jsScope, list []*js.Binding, constant bool) {
	for _, b := range list {
		if id, ok := b.Target.(*js.Identifier); ok && constant {
			owner.define(id.Name.String(), jsBinding{scope: s, init: b.Initializer, constant: true})
		} else {
			owner.bind(b.Target, s, b.Initializer)
		}
		v.walk(s, b.Target)
		v.named(s, b.Initializer, jsConsumer(b.Target))
	}
}

func (v *jsScan) parameters(s *jsScope, p *js.ParameterList) {
	for _, b := range p.List {
		s.bind(b.Target, s, nil)
		v.walk(s, b.Target)
		v.walk(s, b.Initializer)
	}
	s.bind(p.Rest, s, nil)
	v.walk(s, p.Rest)
}

func (v *jsScan) walk(s *jsScope, node js.Node) {
	v.named(s, node, "")
}

// Visit the syntax tree once. The parser's declaration and export indexes
// refer back to these nodes, so traversing those would duplicate calls.
func (v *jsScan) named(s *jsScope, node js.Node, name string) {
	if v.stopped || node == nil || reflect.ValueOf(node).IsNil() {
		return
	}
	v.nodes++
	if v.depth >= maxJSDepth || v.nodes > maxJSNodes || v.ctx.Err() != nil {
		v.stopped = true
		return
	}
	v.depth++
	defer func() { v.depth-- }()
	walk := func(n js.Node) { v.walk(s, n) }
	switch x := node.(type) {
	case *js.ImportDeclaration:
		s.imports(x, v.inline)
	case *js.ExportDeclaration:
		walk(x.Variable)
		walk(x.LexicalDeclaration)
		walk(x.ClassDeclaration)
		walk(x.AssignExpression)
		if x.HoistableDeclaration != nil {
			walk(x.HoistableDeclaration.FunctionDeclaration)
		}
	case *js.BlockStatement:
		s = s.block()
		for _, st := range x.List {
			walk(st)
		}
	case *js.VariableStatement:
		v.declarations(s, s.fn, x.List, false)
	case *js.LexicalDeclaration:
		v.declarations(s, s, x.List, x.Token == token.CONST)
	case *js.FunctionDeclaration:
		if id := x.Function.Name; id != nil {
			s.define(id.Name.String(), jsBinding{init: x.Function, scope: s})
		}
		walk(x.Function)
	case *js.FunctionLiteral:
		if x.Name != nil {
			name = jsConsumer(x.Name)
		}
		s = s.function(name)
		s.expr = x
		if x.Name != nil {
			s.define(x.Name.Name.String(), jsBinding{init: x, scope: s})
		}
		v.parameters(s, x.ParameterList)
		walk(x.Body)
	case *js.ArrowFunctionLiteral:
		s = s.function(name)
		s.expr = x
		v.parameters(s, x.ParameterList)
		walk(x.Body)
	case *js.ExpressionBody:
		walk(x.Expression)
	case *js.ClassDeclaration:
		if id := x.Class.Name; id != nil {
			s.define(id.Name.String(), jsBinding{})
		}
		walk(x.Class)
	case *js.ClassLiteral:
		s = s.block()
		if id := x.Name; id != nil {
			s.define(id.Name.String(), jsBinding{})
		}
		walk(x.SuperClass)
		for _, e := range x.Body {
			walk(e)
		}
	case *js.ClassStaticBlock:
		v.walk(s.function("class initialization"), x.Block)
	case *js.FieldDefinition:
		walk(x.Key)
		if !x.Computed {
			name = jsConsumer(x.Key)
		}
		v.named(s, x.Initializer, name)
	case *js.MethodDefinition:
		walk(x.Key)
		if !x.Computed {
			name = jsConsumer(x.Key)
		}
		v.named(s, x.Body, name)
	case *js.ForStatement:
		s = s.block()
		walk(x.Initializer)
		walk(x.Test)
		walk(x.Update)
		walk(x.Body)
	case *js.ForInStatement:
		s = s.block()
		walk(x.Into)
		walk(x.Source)
		walk(x.Body)
	case *js.ForOfStatement:
		s = s.block()
		walk(x.Into)
		walk(x.Source)
		walk(x.Body)
	case *js.ForLoopInitializerExpression:
		walk(x.Expression)
	case *js.ForLoopInitializerVarDeclList:
		v.declarations(s, s.fn, x.List, false)
	case *js.ForLoopInitializerLexicalDecl:
		walk(&x.LexicalDeclaration)
	case *js.ForDeclaration:
		s.bind(x.Target, s, nil)
		walk(x.Target)
	case *js.ForIntoVar:
		s.fn.bind(x.Binding.Target, s, nil)
		walk(x.Binding.Target)
	case *js.ForIntoExpression:
		v.writes = append(v.writes, jsWrite{s, x.Expression})
		walk(x.Expression)
	case *js.IfStatement:
		walk(x.Test)
		walk(x.Consequent)
		walk(x.Alternate)
	case *js.WhileStatement:
		walk(x.Test)
		walk(x.Body)
	case *js.DoWhileStatement:
		walk(x.Body)
		walk(x.Test)
	case *js.SwitchStatement:
		walk(x.Discriminant)
		s = s.block()
		for _, c := range x.Body {
			walk(c)
		}
	case *js.CaseStatement:
		walk(x.Test)
		for _, st := range x.Consequent {
			walk(st)
		}
	case *js.TryStatement:
		walk(x.Body)
		walk(x.Catch)
		walk(x.Finally)
	case *js.CatchStatement:
		s = s.block()
		s.bind(x.Parameter, s, nil)
		walk(x.Parameter)
		walk(x.Body)
	case *js.WithStatement:
		// Dynamic scope prevents reliable name resolution.
		v.stopped = true
	case *js.LabelledStatement:
		walk(x.Statement)
	case *js.ReturnStatement:
		walk(x.Argument)
	case *js.ThrowStatement:
		walk(x.Argument)
	case *js.ExpressionStatement:
		walk(x.Expression)
	case *js.CallExpression:
		v.calls = append(v.calls, jsCall{s, x})
		walk(x.Callee)
		for _, a := range x.ArgumentList {
			walk(a)
		}
	case *js.NewExpression:
		walk(x.Callee)
		for _, a := range x.ArgumentList {
			walk(a)
		}
	case *js.AssignExpression:
		v.writes = append(v.writes, jsWrite{s, x.Left})
		walk(x.Left)
		v.named(s, x.Right, jsConsumer(x.Left))
	case *js.BinaryExpression:
		walk(x.Left)
		walk(x.Right)
	case *js.ConditionalExpression:
		walk(x.Test)
		walk(x.Consequent)
		walk(x.Alternate)
	case *js.UnaryExpression:
		if x.Operator == token.INCREMENT || x.Operator == token.DECREMENT || x.Operator == token.DELETE {
			v.writes = append(v.writes, jsWrite{s, x.Operand})
		}
		walk(x.Operand)
	case *js.YieldExpression:
		walk(x.Argument)
	case *js.AwaitExpression:
		walk(x.Argument)
	case *js.DotExpression:
		walk(x.Left)
	case *js.PrivateDotExpression:
		walk(x.Left)
	case *js.BracketExpression:
		walk(x.Left)
		walk(x.Member)
	case *js.OptionalChain:
		walk(x.Expression)
	case *js.Optional:
		walk(x.Expression)
	case *js.ArrayLiteral:
		for _, e := range x.Value {
			walk(e)
		}
	case *js.ArrayPattern:
		for _, e := range x.Elements {
			walk(e)
		}
		walk(x.Rest)
	case *js.ObjectLiteral:
		for _, p := range x.Value {
			walk(p)
		}
	case *js.ObjectPattern:
		for _, p := range x.Properties {
			walk(p)
		}
		walk(x.Rest)
	case *js.PropertyKeyed:
		walk(x.Key)
		if !x.Computed {
			name = jsConsumer(x.Key)
		}
		v.named(s, x.Value, name)
	case *js.PropertyShort:
		walk(x.Initializer)
	case *js.SpreadElement:
		walk(x.Expression)
	case *js.SequenceExpression:
		for _, e := range x.Sequence {
			walk(e)
		}
	case *js.TemplateLiteral:
		walk(x.Tag)
		for _, e := range x.Expressions {
			walk(e)
		}
	}
}
