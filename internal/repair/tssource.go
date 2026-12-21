package repair

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/sourcepatch"
	"github.com/evanw/esbuild/pkg/api"
)

// No part of the enclosing module is supplied by the model. The exact
// statement span is determined in the original source before type erasure.
type tsSite struct {
	goal                   Goal
	param, output          string
	prefix, suffix, indent string
}

func tsTestPath(name string) string {
	return strings.TrimSuffix(name, path.Ext(name)) + ".ciphermend.ts"
}

var (
	tsSignature = regexp.MustCompile(`^export async function ([\w$]+)\(([\w$]+): *Uint8Array<ArrayBuffer>\): *Promise<(Badge|string)> *\{$`)
	tsBaseline  = regexp.MustCompile(`^const +([\w$]+) *= *await +globalThis\.crypto\.subtle\.digest\('(SHA-\d+)', *([\w$]+)\.buffer\);?$`)
	tsComment   = regexp.MustCompile(`^// [a-zA-Z0-9_ .,:!?-]+$`)
)

// Match an entire small module. Type erasure alone could hide a second
// declaration, a compiler directive or a different JSX factory. Require the
// original digest to occupy its own line and preserve every other byte.
func locateTS(src []byte, g Goal) *tsSite {
	if len(src) > 16384 || !g.TypeScriptSource() || !g.valid() || Hash(src) != g.SHA {
		return nil
	}
	text := string(src)
	type line struct {
		value string
		start int
	}
	var lines []line
	offset := 0
	for raw := range strings.SplitAfterSeq(text, "\n") {
		value := strings.Trim(raw, " \t\r\n")
		if value != "" {
			lines = append(lines, line{strings.ReplaceAll(value, `"`, "'"), offset + strings.Index(raw, value)})
		}
		offset += len(raw)
	}
	tsx := path.Ext(g.Path) == ".tsx"
	alg := "SHA-" + g.Algorithm[3:]
	wantType := "string"
	if tsx {
		wantType = "Badge"
		if len(lines) < 5 || lines[0].value != "/** @jsx render */" ||
			strings.TrimSuffix(lines[1].value, ";") != "import { render, type Badge } from './view'" ||
			lines[2].value != "function Digest({ hex }: { hex: string }): Badge {" ||
			strings.TrimSuffix(lines[3].value, ";") != "return { label: '"+alg+"', text: hex }" ||
			lines[4].value != "}" {
			return nil
		}
		lines = lines[5:]
	}
	if len(lines) != 0 && tsComment.MatchString(lines[0].value) {
		lines = lines[1:]
	}
	if (!tsx && len(lines) != 4) || (tsx && len(lines) != 5) || lines[len(lines)-1].value != "}" {
		return nil
	}
	sig := tsSignature.FindStringSubmatch(lines[0].value)
	call := tsBaseline.FindStringSubmatch(lines[1].value)
	if sig == nil || call == nil || sig[1] != g.Export || sig[3] != wantType || call[2] != alg ||
		sig[2] != call[3] || !sourcepatch.ValidTSBindings(sig[2], call[1]) ||
		!sourcepatch.ValidTSBindings(g.Export, sig[2]) || g.Export == call[1] {
		return nil
	}
	encoder := "Array.from(new Uint8Array(" + call[1] + "), b => b.toString(16).padStart(2, '0')).join('')"
	encode := strings.TrimSuffix(lines[2].value, ";")
	if tsx {
		if encode != "const hex = "+encoder || strings.TrimSuffix(lines[3].value, ";") != "return <Digest hex={hex} />" {
			return nil
		}
	} else if encode != "return "+encoder {
		return nil
	}
	if !validTSModule(text, tsx) {
		return nil
	}
	prefix := text[:lines[1].start]
	return &tsSite{goal: g, param: sig[2], output: call[1], prefix: prefix,
		suffix: text[lines[1].start+len(lines[1].value):], indent: prefix[strings.LastIndexByte(prefix, '\n')+1:]}
}

// Parse in memory with no project configuration, plugins, imports or execution.
func validTSModule(text string, tsx bool) (valid bool) {
	defer func() {
		if recover() != nil {
			valid = false
		}
	}()
	loader := api.LoaderTS
	if tsx {
		loader = api.LoaderTSX
	}
	result := api.Transform(text, api.TransformOptions{Loader: loader, Target: api.ES2022,
		LogLevel: api.LogLevelSilent, TreeShaking: api.TreeShakingFalse, IgnoreAnnotations: true})
	return len(result.Errors) == 0 && len(result.Warnings) == 0 && len(result.Code) > 0
}

func (p Candidate) withTSSource(body string) (Candidate, string, error) {
	s, g := p.tsSite, p.Goal
	if s == nil || g == nil || *g != s.goal || !g.TypeScriptSource() || !g.valid() ||
		p.Private || p.Files != nil || !p.TypeScript || p.Runtime != "both" ||
		p.TestPath != tsTestPath(g.Path) || p.Regression != "TestDigestContract" ||
		p.Finding.Scope != "integration" || p.Finding.Path != g.Path {
		return Candidate{}, "", invalidGoal
	}
	copied, err := sourcepatch.CheckTS(body, s.param, s.output, g.Algorithm)
	if err != nil {
		return Candidate{}, "", invalidGoal
	}
	newline := "\n"
	if strings.HasPrefix(s.suffix, "\r\n") {
		newline = "\r\n"
	}
	// A long indentation in the original file must not amplify a bounded
	// proposal containing many line breaks into an oversized parser input.
	body = strings.TrimSpace(body)
	continuation := newline + s.indent
	if len(body)+strings.Count(body, "\n")*(len(continuation)-1) > 16384 {
		return Candidate{}, "", invalidGoal
	}
	src := s.prefix + strings.ReplaceAll(body, "\n", continuation) + s.suffix
	tsx := path.Ext(g.Path) == ".tsx"
	if !validTSModule(src, tsx) {
		return Candidate{}, "", invalidGoal
	}
	p.copyView = copied
	p.Files = map[string][]byte{g.Path: []byte(src), p.TestPath: tsOracle(*g, tsx)}
	p.sourceFilesDigest = Digest(p.Files)
	program := "VIEW|"
	if copied {
		program += "COPY|"
	}
	return p, program + strings.ToUpper(g.Algorithm+"|"+g.Encoding), nil
}

// The function, its JSX renderer and the model supply no expected values.
func tsOracle(g Goal, tsx bool) []byte {
	var test strings.Builder
	module := strings.TrimSuffix(path.Base(g.Path), path.Ext(g.Path))
	fmt.Fprintf(&test, "import { %s as subject } from './%s'\n\nexport async function TestDigestContract(): Promise<boolean> {\n", g.Export, module)
	for i, v := range [][]byte{{}, []byte("abc"), {0, 255, 128, 1}} {
		input, _ := json.Marshal(toNumbers(v))
		fmt.Fprintf(&test, "  const value%d = await subject(new Uint8Array([1, ...%s, 2]).subarray(1, %d))\n", i, input, len(v)+1)
		if tsx {
			fmt.Fprintf(&test, "  if (value%d.label !== 'SHA-%s' || value%d.text !== '%s') return false\n", i, g.Algorithm[3:], i, g.oracle(v))
		} else {
			fmt.Fprintf(&test, "  if (value%d !== '%s') return false\n", i, g.oracle(v))
		}
	}
	test.WriteString("  return true\n}\n")
	return []byte(test.String())
}
