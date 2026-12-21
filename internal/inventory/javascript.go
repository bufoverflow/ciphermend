package inventory

import (
	"context"
	"errors"
	"regexp"
	"unicode/utf8"

	js "github.com/grafana/sobek/ast"
	"github.com/grafana/sobek/parser"
)

// Use only the parser. Never load source maps, resolve module files or run JS.
// Separate limits keep large bundles and deeply nested expressions out of the
// parser. Invalid syntax and unsupported extensions fail closed, without a
// speculative second pass over strings, JSX markup or partial syntax trees.
const (
	maxJSFile  = 256 << 10
	maxJSDepth = 192
	maxJSNodes = 50_000
)

var errJS = errors.New("unsupported JavaScript source")

func jsBudget(data []byte) bool {
	if len(data) > maxJSFile || !utf8.Valid(data) {
		return false
	}
	depth, syntax := 0, 0
	for _, c := range data {
		switch c {
		case '(', '[', '{':
			depth++
			if depth > maxJSDepth {
				return false
			}
		case ')', ']', '}':
			if depth > 0 {
				depth--
			}
		case '!', '~', '?', ':', '=', '-', '+', '.', '*', '/', '%', '^', '<', '>', '|', '&', ',':
		default:
			continue
		}
		// Count raw punctuation, including strings. Overestimates deliberately
		// trade coverage of minified bundles for a bound before parsing.
		syntax++
		if syntax > 16384 {
			return false
		}
	}
	return true
}

type jsOptions struct {
	module bool
	inline bool
	offset int
	typed  *tsSource
}

func (r *Report) javascript(ctx context.Context, name string, data []byte, mode jsOptions) (err error) {
	language := "JavaScript"
	if mode.typed != nil {
		language = "TypeScript"
	}
	if !jsBudget(data) {
		r.Gaps = append(r.Gaps, name+": "+language+" source exceeds parser limits or is not UTF-8")
		return errJS
	}
	defer func() {
		// Do not expose parser diagnostics or partial observations.
		if recover() != nil {
			r.Gaps = append(r.Gaps, name+": "+language+" parser stopped on unsupported input")
			err = errJS
		}
	}()
	opts := []parser.Option{parser.WithDisableSourceMaps}
	if mode.module {
		opts = append(opts, parser.IsModule)
	}
	program, err := parser.ParseFile(nil, "", data, 0, opts...)
	if err != nil {
		gap := name + ": unsupported or invalid JavaScript syntax (including JSX markup)"
		if mode.typed != nil {
			gap = name + ": unsupported JavaScript syntax after TypeScript transformation"
		}
		r.Gaps = append(r.Gaps, gap)
		return errJS
	}
	scan := jsScan{ctx: ctx, inline: mode.inline}
	root := jsRoot(mode)
	for _, st := range program.Body {
		scan.walk(root, st)
	}
	if scan.stopped {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		r.Gaps = append(r.Gaps, name+": "+language+" AST exceeded traversal limits or used dynamic scope")
		return errJS
	}
	// Bind all declarations first, including those below a call. A local
	// declaration shadows an outer import throughout its lexical scope.
	for _, w := range scan.writes {
		w.scope.invalidate(w.target)
	}
	var uses []Use
	var consumers []*jsScope
	for _, q := range scan.calls {
		if len(r.Uses)+len(uses) >= maxEntries {
			break
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		ref := q.scope.resolve(q.call.Callee, 0)
		if ref.api == "" {
			continue
		}
		algorithm, purpose := ref.describe(q.scope, q.call.ArgumentList)
		pos := program.File.Position(int(q.call.Idx0()) - 1)
		if mode.typed != nil {
			var ok bool
			if pos.Line, pos.Column, ok = mode.typed.original(pos.Line, pos.Column); !ok {
				r.Gaps = append(r.Gaps, name+": missing original TypeScript source position")
				return errJS
			}
		}
		evidence := language + " AST matched a static module import and direct call"
		if ref.provider == "Web Crypto" {
			evidence = language + " AST matched an unshadowed Web Crypto global and direct call"
		}
		if mode.inline {
			evidence += " (inline HTML script)"
		}
		consumers = append(consumers, q.scope.fn)
		uses = append(uses, Use{Path: name, Line: pos.Line, Column: pos.Column, Language: language, Provider: ref.provider,
			API: ref.api, Algorithm: algorithm, Purpose: purpose, Consumer: q.scope.consumer, Evidence: evidence})
	}
	if r.graph != nil {
		r.graph.javascript(name, data, mode, scan.calls, consumers, len(r.Uses))
	}
	r.Uses = append(r.Uses, uses...)
	r.Gaps = append(r.Gaps, language+" AST covers direct built-in and crypto-js calls with static aliases. Runtime overrides, wrappers, dynamic imports, computed members and algorithm arguments may be unresolved.")
	return nil
}

type jsRef struct{ provider, namespace, api string }

func jsModule(name string) jsRef {
	if name == "crypto" || name == "node:crypto" {
		return jsRef{provider: "node:crypto", namespace: "module"}
	}
	return cryptoJSModule(name)
}

func (v jsRef) member(key string) jsRef {
	if v.provider == "crypto-js" {
		return v.cryptoJSMember(key)
	}
	switch v.namespace {
	case "global":
		if key == "crypto" {
			return jsRef{provider: "Web Crypto", namespace: "webcrypto"}
		}
	case "module", "webcrypto":
		if v.namespace == "module" {
			switch key {
			case "default":
				return v
			case "webcrypto":
				return jsRef{provider: v.provider, namespace: "webcrypto"}
			}
			if _, ok := nodeAPIs[key]; ok {
				return jsRef{provider: v.provider, api: key}
			}
		}
		switch key {
		case "subtle":
			return jsRef{provider: v.provider, namespace: "subtle"}
		case "getRandomValues", "randomUUID":
			return jsRef{provider: v.provider, api: key}
		}
	case "subtle":
		switch key {
		case "digest", "encrypt", "decrypt", "sign", "verify", "generateKey", "deriveKey", "deriveBits", "importKey", "exportKey", "wrapKey", "unwrapKey":
			return jsRef{provider: v.provider, api: "subtle." + key}
		}
	}
	return jsRef{}
}

type jsScope struct {
	parent, fn *jsScope
	expr       js.Expression
	consumer   string
	names      map[string]*jsBinding
}

// A binding holds an import or an initializer plus a destructuring path.
// Unresolved names still reserve a slot to shadow outer declarations.
type jsBinding struct {
	ref      jsRef
	init     js.Expression
	scope    *jsScope
	path     []string
	constant bool
}

func jsRoot(mode jsOptions) *jsScope {
	globals := &jsScope{names: map[string]*jsBinding{}}
	for _, name := range []string{"window", "globalThis", "self"} {
		globals.names[name] = &jsBinding{ref: jsRef{namespace: "global"}}
	}
	globals.names["crypto"] = &jsBinding{ref: jsRef{provider: "Web Crypto", namespace: "webcrypto"}}
	if mode.inline {
		return globals.function("inline script")
	}
	globals.names["require"] = &jsBinding{ref: jsRef{namespace: "require"}}
	if mode.typed != nil {
		for _, shadow := range mode.typed.shadows {
			delete(globals.names, shadow)
		}
	}
	return globals.function("module initialization")
}

func (s *jsScope) block() *jsScope {
	return &jsScope{parent: s, fn: s.fn, consumer: s.consumer, names: map[string]*jsBinding{}}
}

func (s *jsScope) function(name string) *jsScope {
	child := s.block()
	child.fn = child
	child.consumer = name
	if name == "" {
		child.consumer = "anonymous function"
	}
	return child
}

func (s *jsScope) define(name string, b jsBinding) {
	if _, exists := s.names[name]; exists {
		// Ambiguous redeclaration. Do not assign either origin to this name.
		b = jsBinding{}
	}
	s.names[name] = &b
}

func (s *jsScope) lookup(name string) *jsBinding {
	for ; s != nil; s = s.parent {
		if b := s.names[name]; b != nil {
			return b
		}
	}
	return nil
}

func (s *jsScope) imports(d *js.ImportDeclaration, inline bool) {
	c := d.ImportClause
	if c == nil || d.FromClause == nil {
		return
	}
	mod := jsModule(d.FromClause.ModuleSpecifier.String())
	if inline && mod.provider == "node:crypto" {
		mod = jsRef{}
	}
	if id := c.ImportedDefaultBinding; id != nil {
		s.define(id.Name.String(), jsBinding{ref: mod})
	}
	if ns := c.NameSpaceImport; ns != nil {
		s.define(ns.ImportedBinding.String(), jsBinding{ref: mod})
	}
	if c.NamedImports != nil {
		for _, item := range c.NamedImports.ImportsList {
			key, name := item.IdentifierName.String(), item.Alias.String()
			if name == "" {
				name = key
			}
			s.define(name, jsBinding{ref: mod.member(key)})
		}
	}
}

func jsLiteral(e js.Expression) string {
	switch x := e.(type) {
	case *js.StringLiteral:
		if len(x.Literal) <= 96 {
			return x.Value.String()
		}
	case *js.TemplateLiteral:
		if x.Tag == nil && len(x.Expressions) == 0 && len(x.Elements) == 1 && len(x.Elements[0].Literal) <= 96 {
			return x.Elements[0].Parsed.String()
		}
	}
	return ""
}

func jsKey(e js.Expression, computed bool) string {
	if id, ok := e.(*js.Identifier); ok && !computed {
		return id.Name.String()
	}
	return jsLiteral(e)
}

// Resolve only syntax with a known provider. Limit cycles and long alias chains.
func (s *jsScope) resolve(e js.Expression, depth int) jsRef {
	if depth > 24 {
		return jsRef{}
	}
	switch x := e.(type) {
	case *js.Identifier:
		if b := s.lookup(x.Name.String()); b != nil {
			if b.init == nil {
				return b.ref
			}
			ref := b.scope.resolve(b.init, depth+1)
			for _, key := range b.path {
				ref = ref.member(key)
			}
			return ref
		}
	case *js.Optional:
		return s.resolve(x.Expression, depth+1)
	case *js.OptionalChain:
		return s.resolve(x.Expression, depth+1)
	case *js.DotExpression:
		return s.resolve(x.Left, depth+1).member(x.Identifier.Name.String())
	case *js.BracketExpression:
		return s.resolve(x.Left, depth+1).member(jsLiteral(x.Member))
	case *js.CallExpression:
		if len(x.ArgumentList) == 1 && s.resolve(x.Callee, depth+1).namespace == "require" {
			return jsModule(jsLiteral(x.ArgumentList[0]))
		}
	}
	return jsRef{}
}

var jsIdent = regexp.MustCompile(`^[a-zA-Z_$][a-zA-Z0-9_$]{0,127}$`)

func jsConsumer(e js.Expression) string {
	switch x := e.(type) {
	case *js.DotExpression:
		return jsConsumer(&x.Identifier)
	case *js.Identifier:
		if x != nil && jsIdent.MatchString(x.Name.String()) {
			return x.Name.String()
		}
	case *js.StringLiteral:
		// Some parsers encode bare method names as StringLiteral. Never
		// copy a quoted, computed or escaped property into the report.
		if jsIdent.MatchString(x.Literal) {
			return x.Literal
		}
	}
	return ""
}
