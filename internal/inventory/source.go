package inventory

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// A hash call states an operation, not its security requirement. In particular
// a checksum or disposable cache key is never a migration finding by itself.
var purpose = map[string]string{
	"md5": "hash (intent unknown)", "sha1": "hash (intent unknown)", "sha256": "hash (intent unknown)",
	"sha512": "hash (intent unknown)", "sha3": "hash (intent unknown)", "blake2b": "hash (intent unknown)",
	"blake2s": "hash (intent unknown)", "hashlib": "hash (intent unknown)",
	"aes": "encryption", "cipher": "encryption", "des": "encryption", "rc4": "encryption",
	"chacha20": "encryption", "chacha20poly1305": "encryption", "secretbox": "encryption", "box": "encryption",
	"hmac": "message authentication", "poly1305": "message authentication",
	"rand": "randomness", "secrets": "randomness",
	"hkdf": "key derivation", "pbkdf2": "key derivation", "scrypt": "key derivation", "argon2": "key derivation",
	"bcrypt": "password hashing", "ecdsa": "signature", "ed25519": "signature", "dsa": "signature",
	"ecdh": "key agreement", "curve25519": "key agreement", "mlkem": "key encapsulation",
	"tls": "transport security", "x509": "certificate or key handling", "rsa": "public key operation",
}

func goPurpose(pkg, api string) string {
	switch {
	case strings.HasPrefix(api, "GenerateKey"):
		return "key generation"
	case strings.HasPrefix(api, "Sign"), strings.HasPrefix(api, "Verify"):
		return "signature"
	case strings.HasPrefix(api, "Encrypt"), strings.HasPrefix(api, "Decrypt"):
		return "encryption"
	case strings.HasPrefix(api, "NewCTR"), strings.HasPrefix(api, "NewCBC"), strings.HasPrefix(api, "NewGCM"):
		return "encryption"
	}
	if p := purpose[pkg]; p != "" {
		return p
	}
	return "unknown"
}

// Resolve only known constructor and sum names on actual package imports.
// Sum256 has different meanings in crypto/sha256 and crypto/sha3.
var goHashes = map[string]map[string]string{
	"crypto/md5":    {"New": "MD5", "Sum": "MD5"},
	"crypto/sha1":   {"New": "SHA-1", "Sum": "SHA-1"},
	"crypto/sha256": {"New": "SHA-256", "Sum256": "SHA-256", "New224": "SHA-224", "Sum224": "SHA-224"},
	"crypto/sha512": {
		"New": "SHA-512", "Sum512": "SHA-512", "New384": "SHA-384", "Sum384": "SHA-384",
		"New512_224": "SHA-512/224", "Sum512_224": "SHA-512/224", "New512_256": "SHA-512/256", "Sum512_256": "SHA-512/256",
	},
	"crypto/sha3": {
		"New224": "SHA3-224", "Sum224": "SHA3-224", "New256": "SHA3-256", "Sum256": "SHA3-256",
		"New384": "SHA3-384", "Sum384": "SHA3-384", "New512": "SHA3-512", "Sum512": "SHA3-512",
		"NewSHAKE128": "SHAKE128", "SumSHAKE128": "SHAKE128", "NewSHAKE256": "SHAKE256", "SumSHAKE256": "SHAKE256",
	},
}

func goAlgorithm(pkg, api string, args []ast.Expr, providers map[string]string) string {
	if pkg == "golang.org/x/crypto/sha3" {
		pkg = "crypto/sha3"
	}
	if pkg != "crypto/hmac" || api != "New" || len(args) != 2 {
		return goHashes[pkg][api]
	}
	// A constructor passed to hmac.New belongs to this use. It is not a
	// second call. Skip wrappers, variables and shadowed package names.
	sel, ok := ast.Unparen(args[0]).(*ast.SelectorExpr)
	if !ok || !strings.HasPrefix(sel.Sel.Name, "New") {
		return ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Obj != nil {
		return ""
	}
	hashPkg := providers[id.Name]
	// crypto/sha3 constructors return concrete pointers, not hash.Hash.
	if hashPkg == "crypto/sha3" {
		return ""
	}
	if hashPkg == "golang.org/x/crypto/sha3" {
		hashPkg = "crypto/sha3"
	}
	hash := goHashes[hashPkg][sel.Sel.Name]
	if hash == "" || strings.HasPrefix(hash, "SHAKE") {
		return ""
	}
	return "HMAC-" + hash
}

func (r *Report) goSource(name string, data []byte) error {
	positions := token.NewFileSet()
	tree, err := parser.ParseFile(positions, name, data, 0)
	if err != nil {
		return err
	}
	providers := make(map[string]string)
	for _, imp := range tree.Imports {
		pkg, _ := strconv.Unquote(imp.Path.Value)
		if pkg == "C" {
			r.Gaps = append(r.Gaps, name+": cgo boundary unevaluated")
		}
		if !strings.HasPrefix(pkg, "crypto/") && !strings.HasPrefix(pkg, "golang.org/x/crypto/") {
			continue
		}
		alias := path.Base(pkg)
		if imp.Name != nil {
			alias = imp.Name.Name
		}
		if alias == "." || alias == "_" {
			r.Gaps = append(r.Gaps, name+": dot or side-effect crypto import")
			continue
		}
		providers[alias] = pkg
	}
	if len(providers) == 0 && r.graph == nil {
		return nil
	}
	if len(providers) > 0 {
		r.Gaps = append(r.Gaps, "Go inventory covers direct package calls. Build tags, wrappers, and method dispatch are unevaluated.")
	}
	group := goGroup(name, tree.Name.Name)
	fileID := contextID([]string{"go", name})
	ordinals := make(map[string]int)
	var initialization string
	var initSeen bool
	for _, decl := range tree.Decls {
		consumer := "package initialization"
		var node string
		if fn, ok := decl.(*ast.FuncDecl); ok && len(fn.Name.Name) <= 128 {
			consumer = fn.Name.Name
			if r.graph != nil {
				ordinals[consumer]++
				start, end := positions.PositionFor(fn.Pos(), false), positions.PositionFor(fn.End(), false)
				node = r.graph.node(fileID, consumer, ordinals[consumer], data[start.Offset:end.Offset])
				if fn.Recv == nil {
					key := group + ":" + consumer
					if _, exists := r.graph.goDefs[key]; exists {
						// Build-specific variants have no unique declaration.
						r.graph.goDefs[key] = ""
					} else if node != "" {
						r.graph.goDefs[key] = node
					}
				}
			}
		}
		ast.Inspect(decl, func(n ast.Node) bool {
			if len(r.Uses) >= maxEntries {
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			fn := call.Fun
			if g, ok := fn.(*ast.IndexExpr); ok {
				fn = g.X
			}
			if r.graph != nil {
				// Materialize the package node only for a top-level call. An
				// import by itself shouldn't hash every function body twice.
				if consumer == "package initialization" {
					if !initSeen {
						initialization = r.graph.node(fileID, consumer, 0, data)
						initSeen = true
					}
					node = initialization
				}
				r.graph.goCall(node, group, fn)
			}
			sel, ok := fn.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || id.Obj != nil {
				return true
			} // A local declaration shadows an import.
			pkg := providers[id.Name]
			if pkg == "" || len(pkg) > 256 || len(sel.Sel.Name) > 128 {
				return true
			}
			pos := positions.PositionFor(call.Pos(), false)
			if r.graph != nil {
				r.graph.use(node, len(r.Uses))
			}
			r.Uses = append(r.Uses, Use{Path: name, Line: pos.Line, Column: pos.Column, Language: "Go", Provider: pkg, API: sel.Sel.Name,
				Algorithm: goAlgorithm(pkg, sel.Sel.Name, call.Args, providers),
				Purpose:   goPurpose(path.Base(pkg), sel.Sel.Name), Consumer: consumer, Evidence: "import and direct call"})
			return true
		})
	}
	return nil
}

type lexicalAdapter struct {
	language, provider string
	pattern            *regexp.Regexp
}

var (
	py     = lexicalAdapter{"Python", "Python", regexp.MustCompile(`\b(hashlib\.(?:md5|sha1|sha224|sha256|sha384|sha512|sha3_256|new|pbkdf2_hmac|scrypt)|hmac\.(?:new|digest)|secrets\.(?:token_bytes|token_hex|token_urlsafe)|bcrypt\.(?:hashpw|checkpw)|AES\.new)\s*\(`)}
	native = lexicalAdapter{"C/C++", "OpenSSL", regexp.MustCompile(`\b(EVP_(?:EncryptInit_ex|DecryptInit_ex|DigestInit_ex|DigestSignInit|DigestVerifyInit|sha256|sha1|md5|aes_256_gcm)|AES_encrypt|SHA1|SHA256|SHA512|MD5|RAND_bytes|HMAC)\s*\(`)}
)

func lexicalPurpose(api string) string {
	switch api {
	case "createHash", "subtle.digest", "EVP_DigestInit_ex", "EVP_sha1", "EVP_md5", "EVP_sha256", "SHA1", "SHA256", "SHA512", "MD5":
		return purpose["hashlib"]
	case "hashlib.pbkdf2_hmac", "hashlib.scrypt", "pbkdf2", "pbkdf2Sync", "scrypt", "scryptSync", "subtle.deriveKey", "subtle.deriveBits":
		return "key derivation"
	case "createHmac", "HMAC":
		return purpose["hmac"]
	case "randomBytes", "getRandomValues", "randomUUID", "RAND_bytes":
		return "randomness"
	case "createSign", "createVerify", "subtle.sign", "subtle.verify", "EVP_DigestSignInit", "EVP_DigestVerifyInit":
		return "signature"
	case "subtle.generateKey":
		return "key generation"
	case "createCipheriv", "createDecipheriv", "subtle.encrypt", "subtle.decrypt", "AES.new", "AES_encrypt", "EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "EVP_aes_256_gcm":
		return "encryption"
	}
	provider, _, _ := strings.Cut(api, ".")
	if p := purpose[provider]; p != "" {
		return p
	}
	return "unknown"
}

var hashNames = map[string]string{
	"md5": "MD5", "sha1": "SHA-1", "sha-1": "SHA-1", "sha224": "SHA-224", "sha-224": "SHA-224",
	"sha256": "SHA-256", "sha-256": "SHA-256", "sha384": "SHA-384", "sha-384": "SHA-384", "sha512": "SHA-512", "sha-512": "SHA-512",
	"sha3-224": "SHA3-224", "sha3-256": "SHA3-256", "sha3-384": "SHA3-384", "sha3-512": "SHA3-512",
	"sha3_224": "SHA3-224", "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
}

var cipherNames = map[string]string{
	"aes-128-gcm": "AES-128-GCM", "aes-192-gcm": "AES-192-GCM", "aes-256-gcm": "AES-256-GCM",
	"aes-128-cbc": "AES-128-CBC", "aes-192-cbc": "AES-192-CBC", "aes-256-cbc": "AES-256-CBC",
	"aes-128-ctr": "AES-128-CTR", "aes-192-ctr": "AES-192-CTR", "aes-256-ctr": "AES-256-CTR",
	"chacha20-poly1305": "ChaCha20-Poly1305",
}

// Read a single plain literal followed by a comma or closing parenthesis.
// Dynamic expressions, interpolation and escapes remain unresolved. Only
// canonical names from an allowlist enter the inventory.
var firstLiteral = regexp.MustCompile(`^\s*(?:'([A-Za-z0-9_-]{1,32})'|"([A-Za-z0-9_-]{1,32})")\s*[,)]`)

func lexicalAlgorithm(api string, args []byte) string {
	switch api {
	case "hashlib.new", "hashlib.pbkdf2_hmac":
		// Inspect only positions that name an algorithm. In hmac.new and
		// AES.new, for example, the first argument is the key.
	default:
		if method, ok := strings.CutPrefix(api, "hashlib."); ok {
			return hashNames[method]
		}
		return ""
	}
	m := firstLiteral.FindSubmatch(args[:min(len(args), 256)])
	if m == nil {
		return ""
	}
	return knownAlgorithm(api, strings.ToLower(string(m[1])+string(m[2])))
}

func knownAlgorithm(api, literal string) string {
	hash := hashNames[literal]
	if hash == "" {
		return ""
	}
	switch api {
	case "createHmac":
		return "HMAC-" + hash
	case "hashlib.pbkdf2_hmac":
		return "PBKDF2-HMAC-" + hash
	}
	return hash
}

func (r *Report) otherSource(name, ext string, data []byte) {
	var a lexicalAdapter
	switch ext {
	case ".py":
		a = py
	case ".c", ".cpp", ".cc", ".h", ".hpp":
		a = native
	default:
		return
	}
	r.Gaps = append(r.Gaps, a.language+": lexical matches only. Aliases, native code, and dynamic providers require separate verification.")
	// Locate calls on a masked copy, then inspect their first argument at
	// the matching byte offset in the original source.
	masked := bytes.Clone(data)
	maskLiterals(masked, ext == ".py")
	line, offset, lineStart := 1, 0, 0
	for _, hit := range a.pattern.FindAllSubmatchIndex(masked, maxEntries-len(r.Uses)) {
		for offset < hit[2] {
			if data[offset] == '\n' {
				line++
				lineStart = offset + 1
			}
			offset++
		}
		api := string(data[hit[2]:hit[3]])
		r.Uses = append(r.Uses, Use{Path: name, Line: line, Column: hit[2] - lineStart + 1, Language: a.language, Provider: a.provider,
			API: api, Algorithm: lexicalAlgorithm(api, data[hit[1]:]), Purpose: lexicalPurpose(api), Consumer: "unknown", Evidence: "possible call by name"})
	}
}

// Preserve offsets and newlines, avoiding common false positives in comments,
// documentation, and strings. This deliberately does not evaluate expressions.
func maskLiterals(data []byte, python bool) {
	for i := 0; i < len(data); {
		start := i
		c := data[i]
		switch {
		case python && c == '#', !python && bytes.HasPrefix(data[i:], []byte("//")):
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case !python && bytes.HasPrefix(data[i:], []byte("/*")):
			end := bytes.Index(data[i+2:], []byte("*/"))
			if end < 0 {
				i = len(data)
			} else {
				i += end + 4
			}
		case c == '\'' || c == '"' || c == 96:
			n := 1
			if python && i+2 < len(data) && data[i+1] == c && data[i+2] == c {
				n = 3
			}
			i += n
			for i < len(data) {
				if data[i] == '\\' && i+1 < len(data) {
					i += 2
					continue
				}
				if bytes.HasPrefix(data[i:], data[start:start+n]) {
					i += n
					break
				}
				i++
			}
		default:
			i++
			continue
		}
		for j := start; j < i; j++ {
			if data[j] != '\n' {
				data[j] = ' '
			}
		}
	}
}
