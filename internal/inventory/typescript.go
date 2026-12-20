package inventory

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/evanw/esbuild/pkg/api"
	"github.com/go-sourcemap/sourcemap"
)

// Transform a single in-memory module. Never bundle, load tsconfig files,
// resolve imports, run plugins or execute the resulting JavaScript.
func (r *Report) typescript(ctx context.Context, name string, data []byte, tsx bool) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !jsBudget(data) {
		r.Gaps = append(r.Gaps, name+": TypeScript source exceeds parser limits or is not UTF-8")
		return errJS
	}
	defer func() {
		if recover() != nil {
			r.Gaps = append(r.Gaps, name+": TypeScript transformation stopped on unsupported input")
			err = errJS
		}
	}()
	loader := api.LoaderTS
	if tsx {
		loader = api.LoaderTSX
	}
	// esbuild otherwise composes inline maps supplied by the scanned file.
	// Neutralize these and custom JSX factory pragmas at unchanged offsets.
	input := strings.ReplaceAll(string(data), "sourceMappingURL=", "sourceMappingURL_")
	input = strings.ReplaceAll(input, "@jsx", "@jsX")
	out := api.Transform(input, api.TransformOptions{
		Loader: loader, Target: api.ES2022, Sourcefile: "input", LogLevel: api.LogLevelSilent,
		TreeShaking: api.TreeShakingFalse, IgnoreAnnotations: true, LegalComments: api.LegalCommentsNone,
		TsconfigRaw: `{"compilerOptions":{"experimentalDecorators":true}}`,
		Sourcemap:   api.SourceMapExternal, SourcesContent: api.SourcesContentExclude,
	})
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(out.Errors) != 0 {
		r.Gaps = append(r.Gaps, name+": unsupported or invalid TypeScript or TSX syntax")
		return errJS
	}
	if len(out.Code) == 0 { // Pure type declarations have no runtime operations.
		return nil
	}
	r.Gaps = append(r.Gaps, "TypeScript and TSX are scanned per file after type erasure. Project compiler settings, cross-module types and JSX factories are unevaluated.")
	src := &tsSource{data: data, code: out.Code, mapping: out.Map, shadows: tsShadows(data)}
	return r.javascript(ctx, name, out.Code, jsOptions{module: true, typed: src})
}

var (
	tsAmbient      = regexp.MustCompile(`\b(?:declare\s+(?:let|const|var|function|class|namespace|module)\s+|import\s+type\s+(?:\*\s+as\s+)?)(crypto|window|self|globalThis|require)\b`)
	tsNamedImports = regexp.MustCompile(`\bimport\s*(type\s+)?(?:[\w$]+\s*,\s*)?\{([^{}]*)\}`)
)

// Type-only imports and ambient declarations vanish during transformation.
// Conservatively suppress a global with the same name in this file. Actual
// value imports and lexical declarations still bind in their own scopes.
func tsShadows(data []byte) []string {
	masked := bytes.Clone(data)
	maskLiterals(masked, false)
	var shadows []string
	for _, m := range tsAmbient.FindAllSubmatch(masked, -1) {
		shadows = append(shadows, string(m[1]))
	}
	for _, m := range tsNamedImports.FindAllSubmatch(masked, -1) {
		for spec := range strings.SplitSeq(string(m[2]), ",") {
			parts := strings.Fields(spec)
			if len(parts) > 0 && (len(m[1]) > 0 || parts[0] == "type" && len(parts) > 1) {
				shadows = append(shadows, parts[len(parts)-1])
			}
		}
	}
	return shadows
}

type tsSource struct {
	data, code, mapping       []byte
	shadows                   []string
	sm                        *sourcemap.Consumer
	sourceCols, generatedCols map[int][]int
}

// The inventory and Sobek use one-based UTF-8 byte columns. Source maps
// use zero-based UTF-16 code units. Build indexes only for non-ASCII lines.
func tsColumns(data []byte) map[int][]int {
	cols := make(map[int][]int)
	line, offset := 1, 0
	for len(data) != 0 {
		r, size := utf8.DecodeRune(data)
		data = data[size:]
		switch r {
		case '\r', '\n', '\u2028', '\u2029':
			if r == '\r' && len(data) > 0 && data[0] == '\n' {
				data = data[1:]
			}
			line++
			offset = 0
			continue
		}
		if size > 1 && cols[line] == nil {
			index := make([]int, offset+1)
			for i := range index {
				index[i] = i
			}
			cols[line] = index
		}
		if size == 4 {
			cols[line] = append(cols[line], offset)
		}
		offset += size
		if cols[line] != nil {
			cols[line] = append(cols[line], offset)
		}
	}
	return cols
}

func (s *tsSource) original(line, column int) (int, int, bool) {
	if s.sm == nil {
		sm, err := sourcemap.Parse("", s.mapping)
		if err != nil {
			return 0, 0, false
		}
		s.sm = sm
		s.sourceCols, s.generatedCols = tsColumns(s.data), tsColumns(s.code)
	}
	column--
	if index := s.generatedCols[line]; index != nil {
		var found bool
		if column, found = slices.BinarySearch(index, column); !found {
			return 0, 0, false
		}
	}
	file, _, line, column, ok := s.sm.Source(line, column)
	if !ok || file != "input" || line <= 0 || column < 0 {
		return 0, 0, false
	}
	if index := s.sourceCols[line]; index != nil {
		if column >= len(index) {
			return 0, 0, false
		}
		column = index[column]
	}
	return line, column + 1, true
}
