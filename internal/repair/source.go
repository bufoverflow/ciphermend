package repair

import (
	"path"
	"regexp"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/sourcepatch"
	js "github.com/grafana/sobek/ast"
	"github.com/grafana/sobek/parser"
)

const (
	PythonSourcePatch = "python-source-patch"
	JSSourcePatch     = "js-source-patch"
	TSSourcePatch     = "ts-source-patch"
	GoSourcePatch     = "go-source-patch"
)

var (
	returnPrefix = regexp.MustCompile("^return[ \\t]+$")
	returnSuffix = regexp.MustCompile("^[ \\t]*;?[ \\t\\r\\n]*$")
)

// A source edit can share a module with named helper functions. Never allow
// the import, target or Uint8Array to be shadowed by another declaration.
func sourceTarget(decls []js.Statement, factory, export string) js.Statement {
	if !sourcepatch.ValidIdentifier(factory) || !sourcepatch.ValidIdentifier(export) {
		return nil
	}
	seen := map[string]bool{factory: true}
	var target js.Statement
	for _, stmt := range decls {
		fn, local := stmt.(*js.FunctionDeclaration)
		if !local {
			exp, ok := stmt.(*js.ExportDeclaration)
			if !ok || exp.IsDefault || exp.HoistableDeclaration == nil {
				return nil
			}
			fn = exp.HoistableDeclaration.FunctionDeclaration
		}
		if fn == nil || fn.Function == nil || fn.Function.Name == nil {
			return nil
		}
		name := fn.Function.Name.Name.String()
		if seen[name] || !sourcepatch.ValidIdentifier(name) {
			return nil
		}
		seen[name] = true
		if !local && name == export {
			target = stmt
		}
	}
	return target
}

func (p Candidate) SourcePatch() bool {
	return p.Goal != nil && (p.Goal.Kind == JSSourcePatch || p.Goal.Kind == GoSourcePatch || p.Goal.TypeScriptSource() || p.Goal.PythonSource())
}

// ModelMetadata exposes only checked identifiers, contract fields and, for
// JavaScript, a reconstructed expression. It excludes comments and file paths.
func (p Candidate) ModelMetadata() map[string]string {
	if p.Goal == nil {
		return nil
	}
	meta := p.Goal.Metadata()
	if p.Goal.PythonSource() {
		s := p.pySite
		if s == nil || !p.Goal.valid() || *p.Goal != s.goal || p.Private || p.Finding.Scope != "integration" ||
			p.Finding.Path != p.Goal.Path || p.Runtime != "python" || p.TypeScript || p.Files != nil ||
			p.TestPath != pythonTestPath(p.Goal.Path) || p.Regression != "TestDigestContract" {
			return nil
		}
		meta["task"], meta["input"] = PythonSourcePatch, "memoryview"
		meta["factory"], meta["param"] = s.factory, s.param
	} else if p.Goal.TypeScriptSource() {
		s := p.tsSite
		if s == nil || !p.Goal.valid() || *p.Goal != s.goal {
			return nil
		}
		meta["task"], meta["param"], meta["output"] = TSSourcePatch, s.param, s.output
		meta["language"] = strings.TrimPrefix(path.Ext(p.Goal.Path), ".")
	} else if p.Goal.Kind == GoSourcePatch {
		s := p.tagSite
		if s == nil || !p.Goal.valid() || *p.Goal != s.goal {
			return nil
		}
		meta["hmac_alias"], meta["sha_alias"] = s.hmacAlias, s.shaAlias
		meta["key_param"], meta["message_param"] = s.key, s.message
	} else if p.SourcePatch() {
		if p.site == nil || !p.Goal.valid() {
			return nil
		}
		meta["task"], meta["expression"] = JSSourcePatch, p.site.expression
		meta["param"], meta["factory"] = p.site.param, p.site.constructor
	}
	return meta
}

// WithSource splices an actual model-authored function body into the pinned
// module. The second result is a summary for the independent contract check,
// never the source of the implementation.
func (p Candidate) WithSource(body string) (Candidate, string, error) {
	if p.Goal.PythonSource() {
		return p.withPythonSource(body)
	}
	if p.Goal.TypeScriptSource() {
		return p.withTSSource(body)
	}
	if p.Goal != nil && p.Goal.Kind == GoSourcePatch {
		return p.withGoSource(body)
	}
	g, s := p.Goal, p.site
	if !p.SourcePatch() || !g.valid() || s == nil || s.expression == "" || p.Private ||
		p.Finding.Scope != "integration" || p.Finding.Path != g.Path || p.Runtime != "node" ||
		p.Regression != "TestDigestContract" || p.Files != nil {
		return Candidate{}, "", invalidGoal
	}
	copied, err := sourcepatch.Check(body, s.constructor, s.param, g.Algorithm, g.Encoding)
	if err != nil {
		return Candidate{}, "", invalidGoal
	}
	body = strings.ReplaceAll(strings.TrimSpace(body), "\r\n", "\n")
	indent := s.prefix[strings.LastIndexByte(s.prefix, '\n')+1:]
	if strings.Trim(indent, " \t") != "" {
		indent = "  "
	}
	src := s.prefix + strings.ReplaceAll(body, "\n", "\n"+indent) + s.suffix
	if !validPatchedModule(src) {
		return Candidate{}, "", invalidGoal
	}
	p.copyView = copied
	p.Files = p.digestFiles(src)
	p.sourceFilesDigest = Digest(p.Files)
	program := "VIEW|"
	if copied {
		program += "COPY|"
	}
	return p, program + strings.ToUpper(g.Algorithm+"|"+g.Encoding), nil
}

func validPatchedModule(src string) (valid bool) {
	defer func() {
		if recover() != nil {
			valid = false
		}
	}()
	_, err := parser.ParseFile(nil, "", src, 0, parser.IsModule, parser.WithDisableSourceMaps)
	return err == nil
}
