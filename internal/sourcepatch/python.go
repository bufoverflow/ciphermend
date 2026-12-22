package sourcepatch

import (
	"regexp"
	"strings"
)

var pythonIdentifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,79}$`)

// ValidPythonIdentifier excludes keywords, special names, and builtins used
// by the enclosing function, generated test, or allowed expressions. ASCII
// also prevents distinct spellings normalizing to the same Python binding.
func ValidPythonIdentifier(name string) bool {
	if len(name) > 80 || !pythonIdentifier.MatchString(name) || strings.HasPrefix(name, "__") {
		return false
	}
	switch name {
	case "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
		"continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
		"if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
		"try", "while", "with", "yield", "_", "case", "match", "type",
		"bytes", "bytearray", "memoryview", "str", "bool", "eval", "exec", "open", "compile",
		"globals", "locals", "vars", "getattr", "setattr", "delattr", "breakpoint":
		return false
	}
	return true
}

// ValidPythonBindings validates a constructor reference in metadata. The
// caller separately verifies the exact hashlib import in the pinned file.
func ValidPythonBindings(factory, param, algorithm string) bool {
	if (algorithm != "sha256" && algorithm != "sha384" && algorithm != "sha512") ||
		!ValidPythonIdentifier(param) || len(factory) > 87 {
		return false
	}
	name, method, qualified := strings.Cut(factory, ".")
	return (!qualified || method == algorithm) && ValidPythonIdentifier(name) && name != param
}

// CheckPython checks a deliberately small, flat subset of Python. Every
// physical line is one complete statement; no continuations, literals,
// comments, nested suites, decorators, indentation or dynamic calls. Values
// form a single-use chain from the admitted memoryview to the hex string.
// No Python interpreter or repository code runs on the controller.
func CheckPython(body, factory, param, algorithm string) (copied bool, err error) {
	if len(body) > MaxBody || !ValidPythonBindings(factory, param, algorithm) {
		return false, errBody
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines) > 12 {
		return false, errBody
	}
	root, _, _ := strings.Cut(factory, ".")
	c := pythonChecker{factory: factory, live: map[string]value{param: view}, used: map[string]bool{param: true, root: true}}
	for i, line := range lines {
		if line == "" || strings.Trim(line, " ") != line {
			return false, errBody
		}
		if expr, ok := strings.CutPrefix(line, "return "); ok {
			if i == len(lines)-1 && c.expression(strings.TrimLeft(expr, " ")) == result &&
				c.stage == finished && len(c.live) == 0 {
				return c.copied, nil
			}
			return false, errBody
		}
		if lhs, rhs, ok := strings.Cut(line, "="); ok {
			name := strings.TrimRight(lhs, " ")
			if !ValidPythonIdentifier(name) || c.used[name] {
				return false, errBody
			}
			v := c.expression(strings.TrimLeft(rhs, " "))
			if v == invalid {
				return false, errBody
			}
			c.used[name], c.live[name] = true, v
			continue
		}
		// Python's update returns None. Only an unassigned statement
		// on a named, previously constructed hash can consume the view.
		name, tail, ok := strings.Cut(line, ".update(")
		arg, closed := strings.CutSuffix(tail, ")")
		if !ok || !closed || c.stage != created || c.live[name] != hash || !c.input(arg) {
			return false, errBody
		}
		c.stage = updated
	}
	return false, errBody
}

type pythonChecker struct {
	factory string
	live    map[string]value
	used    map[string]bool
	stage   stage
	copied  bool
}

func (c *pythonChecker) take(name string) value {
	v := c.live[name]
	delete(c.live, name)
	return v
}

func (c *pythonChecker) data(expr string) value {
	if v := c.live[expr]; v == view || v == snapshot {
		return c.take(expr)
	}
	name, ok := strings.CutSuffix(expr, ".tobytes()")
	if !ok {
		if arg, call := strings.CutPrefix(expr, "bytes("); call {
			name, ok = strings.CutSuffix(arg, ")")
		}
	}
	if ok && c.take(name) == view {
		return snapshot
	}
	return invalid
}

func (c *pythonChecker) input(arg string) bool {
	v := c.data(arg)
	c.copied = v == snapshot
	return v == view || v == snapshot
}

func (c *pythonChecker) expression(expr string) value {
	base, finalize := strings.CutSuffix(expr, ".hexdigest()")
	var v value
	switch {
	case c.live[base] != invalid:
		v = c.take(base)
	case c.stage == initial && strings.HasPrefix(base, c.factory+"("):
		arg, ok := strings.CutSuffix(base[len(c.factory)+1:], ")")
		if !ok {
			return invalid
		}
		if arg == "" {
			c.stage = created
		} else if c.input(arg) {
			c.stage = updated
		} else {
			return invalid
		}
		v = hash
	default:
		v = c.data(base)
	}
	if !finalize {
		return v
	}
	if v != hash || c.stage != updated {
		return invalid
	}
	c.stage = finished
	return result
}
