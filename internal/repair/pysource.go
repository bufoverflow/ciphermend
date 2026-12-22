package repair

import (
	"cmp"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/sourcepatch"
	"github.com/bufoverflow/ciphermend/internal/worker"
)

type pySite struct {
	goal                   Goal
	param, factory         string
	prefix, suffix, indent string
	newline                string
}

func pythonTestPath(name string) string {
	return worker.PythonTestPath(name)
}

// A pinned hashlib import should not resolve to a repository module on a
// user's normal import path. Reject local packages, native extensions,
// bytecode and symlinked parents as well as plain .py shadows. The worker
// separately isolates sys.path when checking the pinned source and oracle.
func uniquePythonModule(root *os.Root, name string) bool {
	stem := strings.TrimSuffix(path.Base(name), ".py")
	test := path.Base(pythonTestPath(name))
	for dir := path.Dir(name); ; dir = path.Dir(dir) {
		info, err := root.Lstat(dir)
		if err != nil || !info.IsDir() {
			return false
		}
		f, err := root.Open(dir)
		if err != nil {
			return false
		}
		entries, err := f.Readdirnames(8193)
		f.Close()
		if err != nil || len(entries) > 8192 {
			return false
		}
		for _, file := range entries {
			lower := strings.ToLower(file)
			switch path.Ext(lower) {
			case "", ".py", ".pyi", ".pyc", ".pyo", ".so", ".pyd":
			default:
				continue
			}
			base, _, _ := strings.Cut(lower, ".")
			switch base {
			case "hashlib", "_hashlib", "_sha2", "_sha256", "_sha512":
				return false
			}
			if dir == path.Dir(name) && (strings.EqualFold(file, test) ||
				(strings.EqualFold(base, stem) && file != path.Base(name))) {
				return false
			}
		}
		if dir == "." {
			return true
		}
	}
}

var (
	pyModuleImport = regexp.MustCompile(`^import +hashlib(?: +as +(\w+))?$`)
	pyDirectImport = regexp.MustCompile(`^from +hashlib +import +(sha256|sha384|sha512)(?: +as +(\w+))?$`)
	pySignature    = regexp.MustCompile(`^def +(\w+)\( *(\w+)(?: *: *memoryview)? *\) *(?:-> *str *)?:$`)
	pyReturn       = regexp.MustCompile(`^( {1,8})return +([\w.]+)\( *(\w+)\.obj *\)\.hexdigest\(\)$`)
	pyComment      = regexp.MustCompile(`^# [A-Za-z0-9_ .,!?'()-]+$`)
)

// Match the entire module, not just a substring around a return. In
// particular no decorators, encoding cookies, second declarations, hidden
// continuations, default values or executable annotations can change the
// meaning of the constructor, argument, or replacement suite.
func locatePython(src []byte, g Goal) *pySite {
	if len(src) > 16384 || !g.PythonSource() || !g.valid() || Hash(src) != g.SHA {
		return nil
	}
	text := string(src)
	newline := "\n"
	if strings.Contains(text, "\r\n") {
		newline = "\r\n"
	}
	var statements [3]string
	count, offset, start := 0, 0, 0
	for raw := range strings.SplitAfterSeq(text, newline) {
		line := strings.TrimSuffix(raw, newline)
		if line != "" && !pyComment.MatchString(line) {
			if count == len(statements) {
				return nil
			}
			statements[count], start = line, offset
			count++
		}
		offset += len(raw)
	}
	if count != len(statements) {
		return nil
	}
	factory := ""
	if imp := pyModuleImport.FindStringSubmatch(statements[0]); imp != nil {
		factory = cmp.Or(imp[1], "hashlib") + "." + g.Algorithm
	} else if imp := pyDirectImport.FindStringSubmatch(statements[0]); imp != nil && imp[1] == g.Algorithm {
		factory = cmp.Or(imp[2], imp[1])
	} else {
		return nil
	}
	sig := pySignature.FindStringSubmatch(statements[1])
	ret := pyReturn.FindStringSubmatch(statements[2])
	if sig == nil || ret == nil || sig[1] != g.Export || sig[1] == sig[2] ||
		!sourcepatch.ValidPythonBindings(factory, sig[1], g.Algorithm) ||
		!sourcepatch.ValidPythonBindings(factory, sig[2], g.Algorithm) ||
		ret[2] != factory || ret[3] != sig[2] {
		return nil
	}
	return &pySite{goal: g, param: sig[2], factory: factory, newline: newline, indent: ret[1],
		prefix: text[:start+len(ret[1])], suffix: text[start+len(statements[2]):]}
}

func (p Candidate) withPythonSource(body string) (Candidate, string, error) {
	s, g := p.pySite, p.Goal
	if s == nil || g == nil || *g != s.goal || !g.PythonSource() || !g.valid() ||
		p.Private || p.Files != nil || p.TypeScript || p.Runtime != "python" ||
		p.TestPath != pythonTestPath(g.Path) || p.Regression != "TestDigestContract" ||
		p.Finding.Scope != "integration" || p.Finding.Path != g.Path {
		return Candidate{}, "", invalidGoal
	}
	copied, err := sourcepatch.CheckPython(body, s.factory, s.param, g.Algorithm)
	if err != nil {
		return Candidate{}, "", invalidGoal
	}
	suite := strings.ReplaceAll(strings.TrimSuffix(body, "\n"), "\n", s.newline+s.indent)
	src := s.prefix + suite + s.suffix
	if len(src) > 16384 {
		return Candidate{}, "", invalidGoal
	}
	p.copyView = copied
	p.Files = map[string][]byte{g.Path: []byte(src), p.TestPath: pythonOracle(*g)}
	p.sourceFilesDigest = Digest(p.Files)
	program := "VIEW|"
	if copied {
		program += "COPY|"
	}
	return p, program + strings.ToUpper(g.Algorithm+"|"+g.Encoding), nil
}

// The worker supplies the module loaded from the reviewed path. Expected
// outputs come from Go; neither Python imports nor model output decide them.
func pythonOracle(g Goal) []byte {
	var test strings.Builder
	test.WriteString("import importlib.util\nimport unittest\nfrom pathlib import Path\n\n\ndef TestDigestContract(subject):\n")
	for _, data := range [][]byte{{}, []byte("abc"), {0, 255, 128, 1}} {
		test.WriteString("    view = memoryview(bytes([1, ")
		for _, n := range data {
			fmt.Fprintf(&test, "%d, ", n)
		}
		fmt.Fprintf(&test, "2]))[1:-1]\n    if subject.%s(view) != '%s':\n        return False\n", g.Export, g.oracle(data))
	}
	// The worker calls the hook directly. A regular unittest run after
	// merge must also exercise the checked vectors, even in src layouts.
	fmt.Fprintf(&test, `    return True


class TestCiphermendDigest(unittest.TestCase):
    def test_selected_bytes(self):
        path = Path(__file__).with_name(%q)
        spec = importlib.util.spec_from_file_location("_ciphermend_subject", path)
        subject = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(subject)
        self.assertTrue(TestDigestContract(subject))
`, path.Base(g.Path))
	return []byte(test.String())
}
