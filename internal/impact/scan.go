package impact

import (
	"bytes"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	maxFile  = 1 << 20
	maxBytes = 16 << 20
	maxNodes = 20000
	maxHints = 128
	maxLine  = 64 << 10
	maxLines = 250000
)

// Scan walks a read-only snapshot once, never following symlinks or executing
// repository code. Callers can reuse the resulting hints across many repairs.
func Scan(root string, includes func(string) bool) (ScanResult, error) {
	var result ScanResult
	dir, err := os.OpenRoot(root)
	if err != nil {
		return result, err
	}
	defer dir.Close()
	entries, remaining, lines := 0, maxBytes, maxLines
	err = fs.WalkDir(dir.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			result.Coverage.Failed++
			if name == "." {
				return walkErr
			}
			return nil
		}
		entries++
		if result.Coverage.Truncated || entries > maxNodes || remaining <= 0 || lines <= 0 {
			result.Coverage.Truncated = true
			return fs.SkipAll
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git":
				return fs.SkipDir
			case "node_modules", ".venv", "vendor":
				result.Coverage.Excluded++
				return fs.SkipDir
			default:
				return nil
			}
		}
		if !entry.Type().IsRegular() || includes != nil && !includes(name) {
			result.Coverage.Excluded++
			return nil
		}
		ext := strings.ToLower(path.Ext(name))
		switch ext {
		case ".sql", ".prisma", ".proto", ".yaml", ".yml", ".json", ".conf", ".cfg", ".ini", ".toml", ".properties",
			".go", ".py", ".java", ".rs", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		default:
			result.Coverage.Unsupported++
			return nil
		}
		info, err := dir.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFile || len(name) > 1024 {
			result.Coverage.Failed++
			return nil
		}
		if info.Size() > int64(remaining) {
			result.Coverage.Truncated = true
			return fs.SkipAll
		}
		f, err := dir.Open(name)
		if err != nil {
			result.Coverage.Failed++
			return nil
		}
		data, err := io.ReadAll(io.LimitReader(f, int64(min(maxFile, remaining))+1))
		f.Close()
		remaining -= len(data)
		if err != nil || len(data) > maxFile || remaining < 0 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
			result.Coverage.Failed++
			return nil
		}
		lines -= bytes.Count(data, []byte{'\n'}) + 1
		if lines < 0 {
			result.Coverage.Truncated = true
			return fs.SkipAll
		}
		if !result.inspect(name, ext, data) {
			result.Coverage.Failed++
		} else {
			result.Coverage.Scanned++
		}
		return nil
	})
	return result, err
}

var (
	// Capture candidate fields only. A protobuf field number is a tag, never a
	// width. Unknown validator expressions stay explicitly unresolved.
	comments   = regexp.MustCompile(`(?s)/\*.*?(?:\*/|\z)|(?:--|//|#)[^\n]*|'(?:''|[^'])*'`)
	column     = regexp.MustCompile(`(?i)\b([a-z_]\w*)[\x60\]"]?\s+(?:(?:type|set data type)\s+|(?:bytes|string)\??\s+@db\.)?(varbinary|binary|bytea|blob|bytes|varchar|nvarchar|char|character varying|text)\b(?:\s*\(\s*([0-9]+)\s*\))?`)
	proto      = regexp.MustCompile(`(?i)\b(bytes|string)\s+([a-z_]\w*)\s*=\s*([0-9]+)\b([^;]*);`)
	protoLimit = regexp.MustCompile(`(?i)\bmax_(?:bytes|len)\s*[:=]\s*([0-9]+)\s*(?:[\]},;]|$)`)
	apiField   = regexp.MustCompile(`(?i)maxlength|signature|token|\bsig\b`)
	headers    = regexp.MustCompile(`(?i)\b(?:authorization|bearer|jsonwebtoken|jwt|jws)\b`)
	configKey  = regexp.MustCompile(`(?i)\b(?:large_client_header_buffers|limitrequestfieldsize|client_max_body_size|max[-_.]?(?:http[-_.]?)?(?:(?:request|response)[-_.]?)?(?:header|body|payload|message)[-_.]?(?:size|bytes|length)|max[-_.]?(?:recv|send|receive)[-_.]?(?:msg|message)[-_.]?(?:size|length)|mtu)\b`)
	literal    = regexp.MustCompile(`(?i)^([0-9]{1,12})\s*(kib|mib|k|m|b|<<\s*10|<<\s*20)?$`)
)

func field(name string) bool {
	n := strings.ToLower(name)
	return n == "sig" || strings.HasSuffix(n, "_sig") || strings.Contains(n, "signature") ||
		strings.Contains(n, "token") || strings.Contains(n, "jwt") || n == "authorization"
}

func width(value string) int64 {
	n, err := strconv.ParseInt(value, 10, 48)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func parseSize(value string) int64 {
	m := literal.FindStringSubmatch(strings.Trim(strings.ToLower(value), " \t\r\n'\""))
	if m == nil {
		return 0
	}
	n := width(m[1])
	switch strings.ReplaceAll(m[2], " ", "") {
	case "k", "kib", "<<10":
		return n << 10
	case "m", "mib", "<<20":
		return n << 20
	case "b", "":
		return n
	}
	return 0
}

func (s *ScanResult) add(name string, line int, kind string, limit, tag int64) {
	if len(s.Constraints) >= maxHints {
		s.Coverage.Truncated = true
		return
	}
	s.Constraints = append(s.Constraints, Constraint{Path: name, Line: line, Kind: kind, Limit: limit, Field: tag})
}

func (s *ScanResult) inspect(name, ext string, data []byte) bool {
	structured := ext == ".json" || ext == ".yaml" || ext == ".yml"
	if structured {
		// Ignore dependency metadata and unrelated documents before parsing.
		if !configKey.Match(data) && !headers.Match(data) && !apiField.Match(data) {
			return true
		}
		return s.schema(name, data)
	}
	if ext == ".proto" || ext == ".sql" || ext == ".prisma" {
		// Blank comments and string literals while retaining line numbers.
		for _, m := range comments.FindAllIndex(data, -1) {
			for i := m[0]; i < m[1]; i++ {
				if data[i] != '\n' {
					data[i] = ' '
				}
			}
		}
		s.declarations(name, ext, string(data))
		return true
	}
	line, sawHeader, valid := 0, false, true
	for raw := range bytes.Lines(data) {
		line++
		if s.Coverage.Truncated {
			break
		}
		if len(raw) > maxLine {
			valid = false
			continue
		}
		text := strings.TrimSpace(string(raw))
		if text == "" || strings.HasPrefix(text, "//") || strings.HasPrefix(text, "--") || strings.HasPrefix(text, "#") {
			continue
		}
		if !sawHeader && headers.MatchString(text) {
			s.add(name, line, header, 0, 0)
			sawHeader = true
		}
		if pos := configKey.FindStringIndex(text); pos != nil {
			value := strings.TrimLeft(text[pos[1]:], " \t,:=('\"")
			if i := strings.IndexAny(value, ";,})#"); i >= 0 {
				value = value[:i]
			}
			s.config(name, line, text[pos[0]:pos[1]], value)
		}
	}
	return valid
}

func (s *ScanResult) config(name string, line int, key, value string) {
	key = strings.ToLower(key)
	kind := body
	switch {
	case key == "large_client_header_buffers":
		// Nginx requires each individual header field to fit one buffer.
		parts := strings.Fields(value)
		value = ""
		if len(parts) == 2 {
			value = parts[1]
		}
		kind = header
	case strings.Contains(key, "header") || key == "limitrequestfieldsize":
		kind = header
	case key == "mtu":
		kind = mtu
	}
	s.add(name, line, kind, parseSize(value), 0)
}

func (s *ScanResult) declarations(name, ext, text string) {
	pattern := column
	if ext == ".proto" {
		pattern = proto
	}
	line, prev := 1, 0
	for _, m := range pattern.FindAllStringSubmatchIndex(text, -1) {
		if s.Coverage.Truncated {
			return
		}
		line += strings.Count(text[prev:m[0]], "\n")
		prev = m[0]
		group := func(n int) string {
			i, j := m[2*n], m[2*n+1]
			if i == -1 {
				return ""
			}
			return text[i:j]
		}
		if ext != ".proto" {
			if !field(group(1)) {
				continue
			}
			kind := sqlText
			switch strings.ToLower(group(2)) {
			case "varbinary", "binary", "bytea", "blob", "bytes":
				kind = sqlBinary
			}
			s.add(name, line, kind, width(group(3)), 0)
			continue
		}
		if !field(group(2)) {
			continue
		}
		kind := protoRaw
		if strings.EqualFold(group(1), "string") {
			kind = protoText
		}
		var limit int64
		tag := width(group(3))
		if tag < 1 || tag >= 1<<29 || tag >= 19000 && tag <= 19999 {
			tag = 0
		} else if l := protoLimit.FindAllStringSubmatch(group(4), 2); len(l) == 1 {
			limit = width(l[0][1])
		}
		s.add(name, line, kind, limit, tag)
	}
}

// Parse mappings for JSON Schema, OpenAPI and YAML configuration. Avoid
// following aliases, loading references, or guessing maxLength from neighbors.
func (s *ScanResult) schema(name string, data []byte) bool {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var visit func(*yaml.Node, int, bool) bool
	visit = func(n *yaml.Node, depth int, relevant bool) bool {
		if depth > 48 || n.Kind == yaml.AliasNode || n.Anchor != "" || s.Coverage.Truncated {
			return false
		}
		if n.Kind != yaml.MappingNode {
			for _, child := range n.Content {
				if !visit(child, depth+1, relevant) {
					return false
				}
			}
			return true
		}
		encoding := apiText
		var maxLen *yaml.Node
		var typed bool
		for i := 0; i < len(n.Content); i += 2 {
			key, value := n.Content[i].Value, n.Content[i+1].Value
			switch strings.ToLower(key) {
			case "name":
				relevant = relevant || field(value)
			case "type":
				typed = value == "string"
			case "$ref":
				typed = true
			case "format", "contentencoding":
				if value == "byte" || value == "base64" {
					encoding = apiBase64
				}
			case "maxlength":
				maxLen = n.Content[i+1]
			}
		}
		if relevant && maxLen != nil {
			s.add(name, maxLen.Line, encoding, width(maxLen.Value), 0)
		} else if relevant && typed {
			s.add(name, n.Line, encoding, 0, 0)
		}
		for i := 0; i < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode {
				return false
			}
			if configKey.MatchString(k.Value) {
				s.config(name, k.Line, k.Value, v.Value)
			} else if headers.MatchString(k.Value) || (k.Value == "scheme" && strings.EqualFold(v.Value, "bearer")) {
				s.add(name, k.Line, header, 0, 0)
			}
			if !visit(v, depth+1, field(k.Value) || relevant && k.Value == "schema") {
				return false
			}
		}
		return true
	}
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if err == io.EOF {
			return true
		}
		if err != nil || !visit(&doc, 0, false) {
			return false
		}
	}
}
