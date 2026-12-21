package inventory

import (
	"strings"

	js "github.com/grafana/sobek/ast"
)

// Only recognized exports on a resolved built-in provider become observations.
var nodeAPIs = map[string]string{
	"createHash": purpose["hashlib"], "hash": purpose["hashlib"], "createHmac": purpose["hmac"],
	"createCipheriv": "encryption", "createDecipheriv": "encryption", "createCipher": "encryption", "createDecipher": "encryption",
	"publicEncrypt": "encryption", "privateDecrypt": "encryption", "publicDecrypt": "public key operation", "privateEncrypt": "public key operation",
	"createSign": "signature", "createVerify": "signature", "sign": "signature", "verify": "signature",
	"randomBytes": "randomness", "randomInt": "randomness", "randomFill": "randomness", "randomFillSync": "randomness",
	"pbkdf2Sync": "key derivation", "pbkdf2": "key derivation", "scryptSync": "key derivation", "scrypt": "key derivation",
	"hkdf": "key derivation", "hkdfSync": "key derivation", "argon2": "key derivation", "argon2Sync": "key derivation",
	"createECDH": "key agreement", "createDiffieHellman": "key agreement", "diffieHellman": "key agreement",
	"generateKey": "key generation", "generateKeySync": "key generation", "generateKeyPair": "key generation", "generateKeyPairSync": "key generation",
	"createSecretKey": "key handling", "createPrivateKey": "key handling", "createPublicKey": "key handling",
	"timingSafeEqual": "comparison", "encapsulate": "key encapsulation", "decapsulate": "key encapsulation",
}

func jsPurpose(api string) string {
	if p := nodeAPIs[api]; p != "" {
		return p
	}
	switch api {
	case "subtle.importKey", "subtle.exportKey", "subtle.wrapKey", "subtle.unwrapKey":
		return "key handling"
	}
	return lexicalPurpose(api)
}

// Do not interpret an object with spreads, computed keys or duplicate fields.
// A dynamic IV or salt does not prevent reading a distinct literal name.
func jsField(e js.Expression, key string) js.Expression {
	obj, ok := e.(*js.ObjectLiteral)
	if !ok {
		return nil
	}
	var result js.Expression
	for _, item := range obj.Value {
		switch p := item.(type) {
		case *js.PropertyShort:
			if p.Name.Name.String() == key {
				if result != nil || p.Initializer != nil {
					return nil
				}
				result = &p.Name
			}
		case *js.PropertyKeyed:
			if p.Computed {
				return nil
			}
			if jsKey(p.Key, false) == key {
				if result != nil || p.Kind != js.PropertyKindValue {
					return nil
				}
				result = p.Value
			}
		default:
			return nil
		}
	}
	return result
}

// Only follow local const initializers for algorithm arguments. Keep the
// declaration scope so a caller's shadowed names cannot change the result.
func (s *jsScope) algorithmArg(e js.Expression) (*jsScope, js.Expression) {
	for range 24 {
		id, ok := e.(*js.Identifier)
		if !ok {
			return s, e
		}
		b := s.lookup(id.Name.String())
		if b == nil || !b.constant || b.init == nil || b.init.Idx0() >= id.Idx0() {
			break
		}
		s, e = b.scope, b.init
	}
	return s, nil
}

func (s *jsScope) algorithmName(e js.Expression) string {
	s, e = s.algorithmArg(e)
	if _, ok := e.(*js.ObjectLiteral); ok {
		_, e = s.algorithmArg(jsField(e, "name"))
	}
	return strings.ToLower(jsLiteral(e))
}

var webAlgorithms = map[string]string{
	"aes-gcm": "AES-GCM", "aes-cbc": "AES-CBC", "aes-ctr": "AES-CTR", "aes-kw": "AES-KW",
	"rsa-oaep": "RSA-OAEP", "rsa-pss": "RSA-PSS", "rsassa-pkcs1-v1_5": "RSASSA-PKCS1-v1_5",
	"ecdsa": "ECDSA", "ecdh": "ECDH", "ed25519": "Ed25519", "x25519": "X25519",
	"hmac": "HMAC", "pbkdf2": "PBKDF2", "hkdf": "HKDF",
}

func (s *jsScope) webAlgorithm(api string, arg js.Expression) string {
	name := s.algorithmName(arg)
	if api == "subtle.digest" {
		return hashNames[name]
	}
	algorithm := webAlgorithms[name]
	hash := hashNames[s.algorithmName(jsField(arg, "hash"))]
	if hash != "" {
		switch algorithm {
		case "PBKDF2":
			return "PBKDF2-HMAC-" + hash
		case "HMAC", "HKDF", "ECDSA", "RSA-PSS", "RSA-OAEP", "RSASSA-PKCS1-v1_5":
			return algorithm + "-" + hash
		}
	}
	if strings.HasPrefix(algorithm, "AES-") {
		_, bits := s.algorithmArg(jsField(arg, "length"))
		if length, ok := bits.(*js.NumberLiteral); ok && (api == "subtle.generateKey" || api == "subtle.importKey") {
			switch length.Literal {
			case "128", "192", "256":
				return "AES-" + length.Literal + "-" + strings.TrimPrefix(algorithm, "AES-")
			}
		}
	}
	return algorithm
}

// Only catalogued key types can appear in the cross-repository inventory.
var keyPairAlgorithms = func() map[string]string {
	m := map[string]string{"rsa": "RSA", "rsa-pss": "RSA-PSS", "ec": "EC", "dh": "DH", "dsa": "DSA",
		"ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448"}
	for _, id := range []string{"ml-kem-512", "ml-kem-768", "ml-kem-1024", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87"} {
		m[id] = strings.ToUpper(id)
	}
	for _, family := range []string{"SHA2", "SHAKE"} {
		for _, param := range []string{"128s", "128f", "192s", "192f", "256s", "256f"} {
			id := "SLH-DSA-" + family + "-" + param
			m[strings.ToLower(id)] = id
		}
	}
	return m
}()

// Select the documented algorithm argument. Passwords, key data and arbitrary
// strings never become names, even when they resemble algorithm literals.
func (s *jsScope) jsAlgorithm(api string, args []js.Expression) string {
	index := 0
	switch api {
	case "pbkdf2", "pbkdf2Sync":
		index = 4
	case "subtle.importKey":
		index = 2
	case "subtle.wrapKey", "subtle.unwrapKey":
		index = 3
	case "scrypt", "scryptSync":
		return "scrypt"
	}
	if index >= len(args) {
		return ""
	}
	for _, arg := range args[:index+1] {
		if _, ok := arg.(*js.SpreadElement); ok {
			return ""
		}
	}
	s, arg := s.algorithmArg(args[index])
	if strings.HasPrefix(api, "subtle.") && api != "subtle.exportKey" {
		return s.webAlgorithm(api, arg)
	}
	name := strings.ToLower(jsLiteral(arg))
	switch api {
	case "createHash", "hash", "createHmac", "createSign", "createVerify", "sign", "verify":
		return knownAlgorithm(api, name)
	case "createCipheriv", "createDecipheriv", "createCipher", "createDecipher":
		return cipherNames[name]
	case "pbkdf2", "pbkdf2Sync", "hkdf", "hkdfSync":
		if hash := hashNames[name]; hash != "" {
			if api == "hkdf" || api == "hkdfSync" {
				return "HKDF-" + hash
			}
			return "PBKDF2-HMAC-" + hash
		}
	case "generateKey", "generateKeySync":
		return map[string]string{"aes": "AES", "hmac": "HMAC"}[name]
	case "generateKeyPair", "generateKeyPairSync":
		return keyPairAlgorithms[name]
	case "argon2", "argon2Sync":
		return map[string]string{"argon2d": "Argon2d", "argon2i": "Argon2i", "argon2id": "Argon2id"}[name]
	}
	return ""
}

// Resolve selected high-level CryptoJS helpers by their exported name, never
// by message, passphrase, key or configuration values. Only exact package
// specifiers qualify. A global named CryptoJS has no verified module origin.
var cryptoJSHashes = map[string]string{
	"MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
	"SHA384": "SHA-384", "SHA512": "SHA-512", "RIPEMD160": "RIPEMD-160",
}
var cryptoJSCiphers = map[string]string{
	"AES": "AES", "DES": "DES", "TripleDES": "Triple DES", "RC4": "RC4", "Rabbit": "Rabbit",
}

func cryptoJSModule(name string) jsRef {
	mod := jsRef{provider: "crypto-js", namespace: "module"}
	if name == "crypto-js" {
		return mod
	}
	part, ok := strings.CutPrefix(name, "crypto-js/")
	if !ok {
		return jsRef{}
	}
	part = strings.TrimSuffix(part, ".js")
	switch part {
	case "sha1", "sha224", "sha256", "sha384", "sha512", "md5", "ripemd160", "pbkdf2", "aes", "rc4":
		return mod.cryptoJSMember(strings.ToUpper(part))
	case "hmac-sha1", "hmac-sha224", "hmac-sha256", "hmac-sha384", "hmac-sha512", "hmac-md5", "hmac-ripemd160":
		return mod.cryptoJSMember("Hmac" + strings.ToUpper(strings.TrimPrefix(part, "hmac-")))
	case "tripledes":
		return mod.cryptoJSMember("TripleDES")
	case "rabbit":
		return mod.cryptoJSMember("Rabbit")
	}
	return jsRef{}
}

func (v jsRef) cryptoJSMember(key string) jsRef {
	if key == "default" {
		return v
	}
	if v.namespace == "module" {
		if cryptoJSCiphers[key] != "" {
			return jsRef{provider: v.provider, namespace: key}
		}
		if cryptoJSHashes[strings.TrimPrefix(key, "Hmac")] != "" || key == "PBKDF2" || key == "EvpKDF" {
			return jsRef{provider: v.provider, api: key}
		}
	}
	if cryptoJSCiphers[v.namespace] != "" && (key == "encrypt" || key == "decrypt") {
		return jsRef{provider: v.provider, api: v.namespace + "." + key}
	}
	return jsRef{}
}

func (v jsRef) describe(scope *jsScope, args []js.Expression) (string, string) {
	if v.provider != "crypto-js" {
		return scope.jsAlgorithm(v.api, args), jsPurpose(v.api)
	}
	if hash, ok := strings.CutPrefix(v.api, "Hmac"); ok {
		return "HMAC-" + cryptoJSHashes[hash], purpose["hmac"]
	}
	if alg := cryptoJSHashes[v.api]; alg != "" {
		return alg, purpose["hashlib"]
	}
	if cipher, _, ok := strings.Cut(v.api, "."); ok {
		return cryptoJSCiphers[cipher], "encryption"
	}
	return v.api, "key derivation"
}
