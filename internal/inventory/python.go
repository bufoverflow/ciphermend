package inventory

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

// Only this embedded program runs. Neither source paths nor package names are
// passed to the interpreter. Never look up an executable on the checkout's PATH.
//
//go:embed python_ast.py
var pythonAST string

const maxPythonReply = 8 << 20

var errPythonParse = errors.New("incomplete Python static analysis")

// Each scan owns at most one isolated parser process, started lazily on a cache
// miss. Files are length-framed to keep arbitrary source separate from control
// data. A failed or timed-out process is never trusted for subsequent files.
type pythonParser struct {
	cmd         *exec.Cmd
	input       io.WriteCloser
	output      io.Reader
	unavailable bool
}

func startPython(ctx context.Context) *pythonParser {
	paths := []string{"/usr/bin/python3", "/usr/local/bin/python3"}
	if runtime.GOOS == "darwin" {
		paths = append([]string{"/opt/homebrew/bin/python3", "/opt/homebrew/opt/python@3.13/bin/python3.13"}, paths...)
	}
	if runtime.GOOS == "windows" {
		return &pythonParser{unavailable: true}
	}
	for _, path := range paths {
		cmd := exec.CommandContext(ctx, path, "-I", "-S", "-B", "-X", "utf8", "-c", pythonAST)
		cmd.Dir = "/"
		cmd.Env = []string{"LANG=C"}
		in, err := cmd.StdinPipe()
		if err != nil {
			break
		}
		out, err := cmd.StdoutPipe()
		if err != nil {
			in.Close()
			break
		}
		if err := cmd.Start(); err != nil {
			continue
		}
		return &pythonParser{cmd: cmd, input: in, output: out}
	}
	return &pythonParser{unavailable: true}
}

func (p *pythonParser) close() {
	if p.cmd != nil {
		p.input.Close()
		p.cmd.Process.Kill()
		p.cmd.Wait()
		p.cmd = nil
	}
}

func (p *pythonParser) exchange(src []byte) ([]byte, error) {
	if p.cmd == nil || len(src) > maxFile {
		return nil, errPythonParse
	}
	process := p.cmd.Process
	timer := time.AfterFunc(5*time.Second, func() { process.Kill() })
	defer timer.Stop()
	var n uint32
	if binary.Write(p.input, binary.BigEndian, uint32(len(src))) != nil {
		return nil, errPythonParse
	}
	if _, err := p.input.Write(src); err != nil {
		return nil, errPythonParse
	}
	if binary.Read(p.output, binary.BigEndian, &n) != nil || n > maxPythonReply {
		return nil, errPythonParse
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(p.output, raw); err != nil {
		return nil, errPythonParse
	}
	return raw, nil
}

type pythonFacts struct {
	Functions []struct {
		Name       string
		Start, End int
	}
	Uses []struct {
		Owner, Line, Column               int
		Provider, API, Algorithm, Purpose string
		Hint                              bool
	}
	Calls   [][2]int
	Partial bool
}

func (r *Report) pythonSource(p *pythonParser, name string, data []byte) error {
	if p.unavailable {
		r.Gaps = append(r.Gaps, "Python AST parser unavailable. Install a system CPython 3.9+ interpreter for import-aware inventory.")
		r.otherSource(name, ".py", data)
		return errPythonParse
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	raw, err := p.exchange(data)
	if err != nil {
		p.close()
		r.Gaps = append(r.Gaps, "Python parser stopped or exceeded its resource budget.")
		return err
	}
	var facts pythonFacts
	if json.Unmarshal(raw, &facts) != nil || len(facts.Functions) == 0 || len(facts.Functions) > maxEntries ||
		len(facts.Uses) > maxEntries || len(facts.Calls) > 2*maxEntries {
		return errPythonParse
	}
	r.Gaps = append(r.Gaps, "Python AST inventory is static. Module origins, wrappers, method dispatch, reflection and native extensions are unverified.")
	if facts.Partial {
		r.Gaps = append(r.Gaps, name+": dynamic, conditional or wildcard Python imports may be unresolved")
	}
	if len(facts.Uses) == 0 {
		return nil
	}
	fileID := contextID([]string{"python", name})
	nodes := make(map[int]string)
	ordinals := make(map[string]int)
	for i, fn := range facts.Functions {
		if fn.Name == "" || len(fn.Name) > 128 || fn.Start < 0 || fn.End < fn.Start || fn.End > len(data) {
			return errPythonParse
		}
		ordinals[fn.Name]++
		nodes[i] = r.graph.node(fileID, fn.Name, ordinals[fn.Name], data[fn.Start:fn.End])
	}
	for _, e := range facts.Calls {
		if e[0] < 0 || e[0] >= len(nodes) || e[1] < 0 || e[1] >= len(nodes) {
			return errPythonParse
		}
		r.graph.call(nodes[e[0]], nodes[e[1]])
	}
	for _, u := range facts.Uses {
		if u.Owner < 0 || u.Owner >= len(nodes) || u.Line < 1 || u.Column < 1 || u.Line > len(data)+1 || u.Column > len(data)+1 ||
			u.Provider == "" || u.API == "" || len(u.Provider) > 128 || len(u.API) > 128 || len(u.Algorithm) > 64 || len(u.Purpose) > 64 ||
			strings.ContainsAny(u.Provider+u.API+u.Algorithm+u.Purpose, "\r\n\x00") {
			return errPythonParse
		}
	}
	for _, u := range facts.Uses {
		evidence := "Python AST matched a static import"
		if u.Hint {
			evidence = "possible call by name"
		}
		r.graph.use(nodes[u.Owner], len(r.Uses))
		r.Uses = append(r.Uses, Use{Path: name, Line: u.Line, Column: u.Column, Language: "Python",
			Provider: u.Provider, API: u.API, Algorithm: u.Algorithm, Purpose: u.Purpose,
			Consumer: facts.Functions[u.Owner].Name, Evidence: evidence})
	}
	return nil
}
