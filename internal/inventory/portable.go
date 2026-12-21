package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// These adapters only recognize fixed API names, allowlisted configuration
// values or armor headers. No match supplies a patch or proof of security use.
type portableAdapter struct {
	language string
	pattern  *regexp.Regexp
	style    string
}

var portable = func() map[string]portableAdapter {
	adapters := map[string]portableAdapter{}
	add := func(suffixes, language, style, pattern string) {
		a := portableAdapter{language, regexp.MustCompile(pattern), style}
		for _, ext := range strings.Fields(suffixes) {
			adapters[ext] = a
		}
	}
	const jvm = `\b((?:MessageDigest|Mac|Cipher|Signature|SSLContext|KeyPairGenerator|SecretKeyFactory)\.getInstance)\s*\(`
	add(".java", "Java", "call", jvm)
	add(".kt .kts", "Kotlin", "call", jvm)
	add(".scala .sc", "Scala", "call", jvm)
	add(".groovy .gvy .gradle", "Groovy", "call", jvm)
	const dotnet = `\b((?:SHA1|SHA256|SHA384|SHA512|MD5|HMACSHA256|HMACSHA512)\.(?:Create|HashData)|(?:Aes|RSA)\.Create|RandomNumberGenerator\.GetBytes)\s*\(`
	add(".cs .csx", "C#", "call", dotnet)
	add(".fs .fsx", "F#", "call", dotnet)
	add(".rs", "Rust", "call", `\b((?:Sha1|Sha224|Sha256|Sha384|Sha512|Md5)::(?:digest|new))\s*\(`)
	add(".swift", "Swift", "call", `\b((?:SHA1|SHA256|SHA384|SHA512|MD5)\.hash|AES\.GCM\.(?:seal|open))\s*\(`)
	add(".m .mm", "Objective-C", "call", `\b(CC_MD5|CC_SHA1|CC_SHA224|CC_SHA256|CC_SHA384|CC_SHA512|SecRandomCopyBytes)\s*\(`)
	add(".cxx .hh .hxx .ipp .inl .cu .cuh", "C/C++", "call", native.pattern.String())
	add(".rb .rake .gemspec .ru", "Ruby", "hash-comment", `\b(Digest::(?:MD5|SHA1|SHA256|SHA384|SHA512)\.(?:hexdigest|digest)|OpenSSL::Digest\.new)\s*\(`)
	add(".php .php8 .phtml", "PHP", "call", `\b(md5|sha1|hash|hash_hmac|random_bytes|password_hash)\s*\(`)
	add(".pl .pm", "Perl", "hash-comment", `\b((?:md5|sha1|sha256|sha384|sha512)(?:_hex|_base64)?)\s*\(`)
	add(".dart", "Dart", "call", `\b((?:md5|sha1|sha224|sha256|sha384|sha512)\.convert)\s*\(`)
	add(".sql .psql", "SQL", "sql", `(?i)\b(md5|sha1|hashbytes)\s*\(`)
	add(".sh .bash .zsh .ksh .fish", "Shell", "hash-comment", `(?m)^[ \t]*(md5sum|sha1sum|sha224sum|sha256sum|sha384sum|sha512sum)(?:[ \t]|$)`)
	add(".json .jsonc .yaml .yml .toml .ini .conf .cfg .properties .tf .tfvars .hcl .cnf .env", "Configuration", "config",
		`(?im)^[ \t]*\{?[ \t]*["']?(algorithm|alg|hash_algorithm|digest_algorithm|cipher|tls_min_version|ssl_protocol)["']?[ \t]*[:=][ \t]*["']?([a-z0-9_.-]{1,32})["']?[ \t]*[,;}]?[ \t]*(?:#[^\n]*)?\r?$`)
	add(".pem .key .pub .crt .cer .csr .p8 .pkcs8", "Key material", "armor",
		`(?m)^-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY|(?:RSA )?PUBLIC KEY|CERTIFICATE(?: REQUEST)?)-----\r?$|^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))[ \t]+`)
	return adapters
}()

func portableSuffix(ext string) bool {
	_, ok := portable[ext]
	return ok
}

var portableAlgorithms = map[string]string{
	"aes": "AES", "aes-gcm": "AES-GCM", "aes/gcm/nopadding": "AES-GCM", "rsa": "RSA",
	"ed25519": "ED25519", "hmacsha256": "HMAC-SHA-256", "hmacsha512": "HMAC-SHA-512",
	"tlsv1": "TLS-1.0", "tlsv1.0": "TLS-1.0", "tlsv1.1": "TLS-1.1", "tlsv1.2": "TLS-1.2", "tlsv1.3": "TLS-1.3",
	"hs256": "HS256", "es256": "ES256", "rs256": "RS256",
}

func portableName(s string) string {
	lower := strings.ToLower(s)
	if hash := hashNames[lower]; hash != "" {
		return hash
	}
	if cipher := cipherNames[lower]; cipher != "" {
		return cipher
	}
	return portableAlgorithms[lower]
}

// Read only required algorithm arguments. In particular password_hash and
// random_bytes take data or a size in the first position.
var portableArgument = regexp.MustCompile(`^\s*(?:'([A-Za-z0-9_./-]{1,32})'|"([A-Za-z0-9_./-]{1,32})")\s*[,)]`)

func portableCall(api string, args []byte) string {
	id := strings.ToLower(api)
	switch id {
	case "hash", "hash_hmac", "hashbytes", "openssl::digest.new", "messagedigest.getinstance", "mac.getinstance",
		"signature.getinstance", "sslcontext.getinstance", "keypairgenerator.getinstance", "secretkeyfactory.getinstance", "cipher.getinstance":
		m := portableArgument.FindSubmatch(args[:min(len(args), 256)])
		if m == nil {
			return ""
		}
		literal := string(m[1]) + string(m[2])
		if id == "hash_hmac" {
			if hash := hashNames[strings.ToLower(literal)]; hash != "" {
				return "HMAC-" + hash
			}
			return ""
		}
		return portableName(literal)
	case "evp_aes_256_gcm":
		return "AES-256-GCM"
	case "aes.gcm.seal", "aes.gcm.open":
		return "AES-GCM"
	}
	id = strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(id, "digest::"), "cc_"), "evp_")
	id, _, _ = strings.Cut(id, ".")
	id, _, _ = strings.Cut(id, "::")
	id, _, _ = strings.Cut(id, "_")
	return portableName(strings.TrimSuffix(id, "sum"))
}

func (r *Report) portableSource(name, ext string, data []byte) error {
	a, ok := portable[ext]
	if !ok || len(data) > maxFile || bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) || (ext == ".json" && !json.Valid(data)) {
		return errors.New("unsupported or invalid lexical input")
	}
	remaining := maxEntries - len(r.Uses) - len(r.Dependencies)
	if remaining <= 0 {
		return nil
	}
	r.Gaps = append(r.Gaps, a.language+": lexical inventory only. Verify provider, security intent and reachability independently.")
	masked := data
	if a.style != "config" && a.style != "armor" {
		masked = bytes.Clone(data)
		maskLiterals(masked, a.style == "hash-comment")
		if a.language == "PHP" {
			maskLiterals(masked, true)
		}
		if a.style == "sql" {
			for line := range bytes.Lines(masked) {
				if i := bytes.Index(line, []byte("--")); i >= 0 {
					clear(line[i:])
				}
			}
		}
	}
	line, start, offset := 1, 0, 0
	for _, hit := range a.pattern.FindAllSubmatchIndex(masked, remaining) {
		ssh := a.style == "armor" && hit[2] < 0
		if ssh {
			hit[2], hit[3] = hit[4], hit[5]
		}
		for offset < hit[2] {
			if data[offset] == '\n' {
				line++
				start = offset + 1
			}
			offset++
		}
		u := Use{Path: name, Line: line, Column: hit[2] - start + 1, Language: a.language, Consumer: "unknown",
			Provider: "unresolved", API: string(data[hit[2]:hit[3]]), Purpose: "unknown", Evidence: "lexical API match"}
		switch a.style {
		case "armor":
			u.Provider, u.Purpose, u.Evidence = "PEM", "certificate or key handling", "lexical armor header only"
			if ssh {
				u.Provider = "OpenSSH"
			}
		case "config":
			u.Algorithm = portableName(string(data[hit[4]:hit[5]]))
			if u.Algorithm == "" {
				continue
			}
			u.Evidence = "lexical configuration value"
		default:
			u.Algorithm = portableCall(u.API, data[hit[1]:])
			u.Purpose = lexicalPurpose(u.API)
		}
		if strings.HasPrefix(u.Algorithm, "TLS-") {
			u.Purpose = "transport security"
		} else if strings.HasPrefix(u.Algorithm, "HMAC-") {
			u.Purpose = "message authentication"
		} else if strings.HasPrefix(u.Algorithm, "SHA") || u.Algorithm == "MD5" {
			u.Purpose = "hash (intent unknown)"
		}
		r.Uses = append(r.Uses, u)
	}
	return nil
}
