"""Embedded inventory parser. Never import, evaluate or execute scanned code."""

import ast
import json
import re
import resource
import sys


# The reply contains only known API names and algorithm labels, positions,
# bounded function names and local graph indexes. Never send source arguments.
HASH = "hash (intent unknown)"
MAC = "message authentication"
KDF = "key derivation"
KEY = "key generation"
RNG = "randomness"
CIPHER = "encryption"
PASSWORD = "password hashing"
SIGN = "signature"
CERT = "certificate or key handling"
HAZ = "cryptography.hazmat.primitives."
HASHES = {
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-224", "sha256": "SHA-256",
    "sha384": "SHA-384", "sha512": "SHA-512", "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256", "sha3_384": "SHA3-384", "sha3_512": "SHA3-512",
    "shake_128": "SHAKE128", "shake_256": "SHAKE256",
    "blake2b": "BLAKE2b", "blake2s": "BLAKE2s",
}
DIGESTS = dict(HASHES)
DIGESTS.update({value.lower(): value for value in HASHES.values()})
DIGESTS.update({"sha512_224": "SHA-512/224", "sha512_256": "SHA-512/256",
                "ripemd160": "RIPEMD-160", "sm3": "SM3"})
ALGORITHMS = {}


def register(module, purpose, algorithm, names):
    for name in names.split():
        ALGORITHMS[module + "." + name] = (purpose, algorithm)


for method, digest in HASHES.items():
    register("hashlib", HASH, digest, method)
register("hashlib", HASH, "", "new file_digest")
register("hashlib", KDF, "", "pbkdf2_hmac")
register("hashlib", KDF, "scrypt", "scrypt")
register("hmac", MAC, "", "new HMAC digest")
register("hmac", "comparison", "", "compare_digest")
register("secrets", "comparison", "", "compare_digest")
register("secrets", RNG, "", "token_bytes token_hex token_urlsafe randbits randbelow choice SystemRandom")
register("os", RNG, "", "urandom getrandom")
register("uuid", RNG, "", "uuid4")
register("uuid", HASH, "MD5", "uuid3")
register("uuid", HASH, "SHA-1", "uuid5")
register("random", RNG, "", "SystemRandom")
register("random", RNG, "MT19937", "Random random randint randrange choice choices sample shuffle randbytes getrandbits")
register("ssl", "transport security", "TLS", "create_default_context SSLContext wrap_socket get_server_certificate")
register("ssl", RNG, "", "RAND_bytes RAND_pseudo_bytes")
register("bcrypt", PASSWORD, "bcrypt", "hashpw checkpw gensalt")
register("bcrypt", KDF, "bcrypt-pbkdf", "kdf")
register("argon2", PASSWORD, "Argon2", "PasswordHasher hash_password verify_password")
register("argon2.low_level", PASSWORD, "Argon2", "hash_secret hash_secret_raw verify_secret")
register("passlib.context", PASSWORD, "", "CryptContext")
register("rsa", KEY, "RSA", "newkeys")
register("rsa", SIGN, "RSA", "sign sign_hash verify")
register("rsa", CIPHER, "RSA", "encrypt decrypt")
register("ecdsa.SigningKey", KEY, "ECDSA", "generate")
register("OpenSSL.crypto", CERT, "X.509", "load_certificate dump_certificate X509")
register("OpenSSL.crypto", CERT, "", "load_privatekey load_publickey PKey")
for scheme, algorithm in {"bcrypt": "bcrypt", "argon2": "Argon2", "scrypt": "scrypt",
                          "pbkdf2_sha256": "PBKDF2-HMAC-SHA-256",
                          "pbkdf2_sha512": "PBKDF2-HMAC-SHA-512"}.items():
    register("passlib.hash." + scheme, PASSWORD, algorithm, "hash verify")
for provider in ("jwt", "jose.jwt"):
    register(provider, SIGN, "", "encode decode")
register("nacl.secret", CIPHER, "XSalsa20-Poly1305", "SecretBox")
register("nacl.secret", CIPHER, "XChaCha20-Poly1305", "Aead")
register("nacl.signing", SIGN, "Ed25519", "SigningKey VerifyKey")
register("nacl.signing.SigningKey", KEY, "Ed25519", "generate")
register("nacl.public.PrivateKey", KEY, "X25519", "generate")
register("nacl.public", CIPHER, "", "Box SealedBox")
register("nacl.utils", RNG, "", "random randombytes_deterministic")
for scheme in ("argon2id", "argon2i", "scrypt"):
    register("nacl.pwhash." + scheme, KDF, scheme, "kdf")
    register("nacl.pwhash." + scheme, PASSWORD, scheme, "str verify")

# PyCA cryptography. Match actual constructor names, not arbitrary methods.
PYCA_HASHES = {name.upper().replace("SHAKE_", "SHAKE"): digest for name, digest in HASHES.items()}
PYCA_HASHES.update({"SHA512_224": "SHA-512/224", "SHA512_256": "SHA-512/256", "SM3": "SM3"})
for name, digest in PYCA_HASHES.items():
    register(HAZ + "hashes", HASH, digest, name)
register(HAZ + "hmac", MAC, "HMAC", "HMAC")
register(HAZ + "cmac", MAC, "CMAC", "CMAC")
register(HAZ + "poly1305", MAC, "Poly1305", "Poly1305")
register(HAZ + "kdf.pbkdf2", KDF, "PBKDF2", "PBKDF2HMAC")
register(HAZ + "kdf.hkdf", KDF, "HKDF", "HKDF HKDFExpand")
register(HAZ + "kdf.scrypt", KDF, "scrypt", "Scrypt")
register(HAZ + "kdf.argon2", KDF, "Argon2id", "Argon2id")
register("cryptography.fernet", CIPHER, "Fernet", "Fernet MultiFernet")
register("cryptography.fernet.Fernet", KEY, "Fernet", "generate_key")
register("cryptography.x509", CERT, "X.509",
         "load_pem_x509_certificate load_der_x509_certificate load_pem_x509_certificates CertificateBuilder")
register(HAZ + "serialization", CERT, "",
         "load_pem_private_key load_pem_public_key load_der_public_key load_der_private_key load_ssh_private_key load_ssh_public_key")
for cls, alg in {"AESGCM": "AES-GCM", "AESCCM": "AES-CCM", "AESOCB3": "AES-OCB3",
                 "AESSIV": "AES-SIV", "AESGCMSIV": "AES-GCM-SIV",
                 "ChaCha20Poly1305": "ChaCha20-Poly1305"}.items():
    register(HAZ + "ciphers.aead", CIPHER, alg, cls)
    register(HAZ + "ciphers.aead." + cls, KEY, alg, "generate_key")
for cipher in ("AES", "AES128", "AES256", "Camellia", "TripleDES", "ARC4", "Blowfish",
               "CAST5", "IDEA", "SEED", "SM4", "ChaCha20"):
    label = {"AES128": "AES-128", "AES256": "AES-256", "ARC4": "RC4", "TripleDES": "3DES"}.get(cipher, cipher)
    register(HAZ + "ciphers.algorithms", CIPHER, label, cipher)
    register("cryptography.hazmat.decrepit.ciphers.algorithms", CIPHER, label, cipher)
register(HAZ + "ciphers", CIPHER, "", "Cipher")
register(HAZ + "asymmetric.ec", SIGN, "ECDSA", "ECDSA")
register(HAZ + "asymmetric.ec", "key agreement", "ECDH", "ECDH")
for family in ("rsa", "ec", "dsa"):
    register(HAZ + "asymmetric." + family, KEY, family.upper(), "generate_private_key")
for family in ("Ed25519", "Ed448", "X25519", "X448"):
    provider = HAZ + "asymmetric." + family.lower() + "." + family
    register(provider + "PrivateKey", KEY, family, "generate")
    register(provider + "PrivateKey", CERT, family, "from_private_bytes")
    register(provider + "PublicKey", CERT, family, "from_public_bytes")

for prefix in ("Crypto.", "Cryptodome."):
    for name, digest in dict(PYCA_HASHES, MD4="MD4", RIPEMD160="RIPEMD-160").items():
        register(prefix + "Hash." + name, HASH, digest, "new")
    register(prefix + "Hash.HMAC", MAC, "", "new")
    register(prefix + "Hash.CMAC", MAC, "CMAC", "new")
    for cipher in ("AES", "DES", "DES3", "ARC2", "ARC4", "Blowfish", "ChaCha20", "ChaCha20_Poly1305", "Salsa20"):
        label = {"DES3": "3DES", "ARC2": "RC2", "ARC4": "RC4", "ChaCha20_Poly1305": "ChaCha20-Poly1305"}.get(cipher, cipher)
        register(prefix + "Cipher." + cipher, CIPHER, label, "new")
    register(prefix + "Cipher.PKCS1_OAEP", CIPHER, "RSA-OAEP", "new")
    register(prefix + "Signature.pss", SIGN, "RSA-PSS", "new")
    register(prefix + "Signature.pkcs1_15", SIGN, "RSASSA-PKCS1-v1_5", "new")
    register(prefix + "Signature.eddsa", SIGN, "EdDSA", "new")
    for family in ("RSA", "ECC", "DSA"):
        register(prefix + "PublicKey." + family, KEY, family, "generate")
    register(prefix + "Random", RNG, "", "get_random_bytes")
    for name in ("PBKDF2", "HKDF", "scrypt"):
        register(prefix + "Protocol.KDF", KDF, name, name)

JWT = {"HS256", "HS384", "HS512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
       "ES256", "ES384", "ES512", "ES256K", "EdDSA", "none"}
MODES = {"CBC", "CTR", "OFB", "ECB", "CFB", "GCM", "CCM", "SIV", "OCB", "EAX", "XTS"}


def arg(node, index, keyword):
    if any(isinstance(a, ast.Starred) for a in node.args) or any(k.arg is None for k in node.keywords):
        return None
    matches = [k.value for k in node.keywords if k.arg == keyword]
    if index < len(node.args):
        matches.append(node.args[index])
    return matches[0] if len(matches) == 1 else None


def string(value):
    if isinstance(value, ast.Constant) and isinstance(value.value, str) and len(value.value) <= 32:
        return value.value
    return ""


def algorithm(scope, node, api, default):
    if api in ("hashlib.new", "hashlib.pbkdf2_hmac"):
        item = arg(node, 0, "name" if api.endswith(".new") else "hash_name")
        digest = DIGESTS.get(string(item).lower(), "")
        return "PBKDF2-HMAC-" + digest if digest and api.endswith("pbkdf2_hmac") else digest
    if api == "hashlib.file_digest":
        return DIGESTS.get(string(arg(node, 1, "digest")).lower(), "")
    if api in ("hmac.new", "hmac.digest", "hmac.HMAC", "Crypto.Hash.HMAC.new", "Cryptodome.Hash.HMAC.new"):
        item = arg(node, 2, "digest" if api == "hmac.digest" else "digestmod")
        digest = DIGESTS.get(string(item).lower(), "")
        ref = scope.resolve(item)
        if ref.startswith("hashlib."):
            digest = HASHES.get(ref[8:], "")
        elif ref.startswith(("Crypto.Hash.", "Cryptodome.Hash.")):
            purpose, digest = ALGORITHMS.get(ref + ".new", ("", ""))
            if purpose != HASH:
                return ""
        return "HMAC-" + digest if digest else ""
    if api in (HAZ + "hmac.HMAC", HAZ + "kdf.pbkdf2.PBKDF2HMAC",
               HAZ + "kdf.hkdf.HKDF", HAZ + "kdf.hkdf.HKDFExpand"):
        item = arg(node, 1 if api.endswith("hmac.HMAC") else 0, "algorithm")
        if isinstance(item, ast.Call):
            ref = scope.resolve(item.func)
            if ref.startswith(HAZ + "hashes.") and ref in ALGORITHMS:
                prefix = "PBKDF2-HMAC" if default == "PBKDF2" else default
                return prefix + "-" + ALGORITHMS[ref][1]
    if api in ("jwt.encode", "jose.jwt.encode", "jwt.decode", "jose.jwt.decode"):
        if api.endswith("decode"):
            item = arg(node, 2, "algorithms")
            if isinstance(item, (ast.List, ast.Tuple)) and len(item.elts) == 1:
                item = item.elts[0]
        else:
            item = arg(node, 2, "algorithm")
        return string(item) if string(item) in JWT else ""
    if api.endswith(".Cipher.AES.new"):
        mode = scope.resolve(arg(node, 1, "mode"))
        if mode.startswith(api[:-3] + "MODE_") and mode.rpartition("_")[2] in MODES:
            return "AES-" + mode.rpartition("_")[2]
    if api == HAZ + "ciphers.Cipher":
        cipher, mode = arg(node, 0, "algorithm"), arg(node, 1, "mode")
        if isinstance(cipher, ast.Call) and isinstance(mode, ast.Call):
            selected = scope.resolve(mode.func)
            ref = scope.resolve(cipher.func)
            label = ALGORITHMS.get(ref, ("", ""))[1]
            if (ref.startswith(HAZ + "ciphers.algorithms.") and label.startswith("AES")
                    and selected.startswith(HAZ + "ciphers.modes.") and selected.split(".")[-1] in MODES):
                return label + "-" + selected.split(".")[-1]
    return default


class Scope:
    def __init__(self, parent, owner, body=(), cls=""):
        self.parent = parent
        self.owner = owner
        self.direct = set(body)
        self.cls = cls
        self.names = {}
        self.wildcard = False

    def bind(self, name, value=None):
        if name and not (isinstance(value, str) and self.names.get(name) == value):
            self.names[name] = None if name in self.names else value

    def lookup(self, name):
        scope = self
        while scope:
            if scope.wildcard:
                return scope, None
            if name in scope.names:
                return scope, scope.names[name]
            scope = scope.parent
        # Preserve the older unbound-name hints for snippets. A local of
        # unknown provenance, including a parameter, never reaches this path.
        if name in ("hashlib", "hmac", "secrets", "bcrypt", "AES"):
            return self, "?" + name
        return self, None

    def resolve(self, expr, depth=0):
        if depth >= 16:
            return ""
        if isinstance(expr, ast.Attribute) and len(expr.attr) <= 64:
            base = self.resolve(expr.value, depth + 1)
            return base + "." + expr.attr if base else ""
        if isinstance(expr, ast.Name):
            owner, binding = self.lookup(expr.id)
            if isinstance(binding, str):
                return binding
            if isinstance(binding, ast.expr) and binding.lineno < expr.lineno:
                # Resolve the initializer where it was declared. A shadowing
                # name in a caller cannot retroactively change a module alias.
                return owner.resolve(binding, depth + 1)
        return ""


class Index(ast.NodeVisitor):
    # Collect bindings before resolving calls. Assignments anywhere in a
    # function, including those below a call, can shadow an imported name.
    def __init__(self, tree, source):
        self.functions = [dict(name="module initialization", start=0, end=len(source))]
        self.lines = [0]
        self.lines.extend(m.end() for m in re.finditer(br"\r\n?|\n", source))
        self.scope = Scope(None, 0, tree.body)
        self.calls = []
        self.partial = False
        self.visited = 0
        self.visit(tree)

    def visit(self, node):
        self.visited += 1
        if self.visited > 150000:
            raise ValueError
        super().visit(node)

    def imports(self, node, prefix):
        if node not in self.scope.direct:
            self.partial = True
            prefix = None
        for alias in node.names:
            if alias.name == "*":
                self.scope.wildcard = self.partial = True
                continue
            target = alias.asname or alias.name.partition(".")[0]
            imported = alias.name if alias.asname else target
            value = prefix + imported if prefix is not None and len(imported) <= 128 else None
            self.scope.bind(target, value)

    def visit_Import(self, node):
        self.imports(node, "")

    def visit_ImportFrom(self, node):
        self.imports(node, node.module + "." if not node.level and len(node.module) <= 128 else None)

    def visit_Assign(self, node):
        if node in self.scope.direct and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            self.scope.bind(node.targets[0].id, node.value)
            self.visit(node.value)
        else:
            self.generic_visit(node)

    def visit_NamedExpr(self, node):
        # Assignment expressions in comprehensions bind in the enclosing scope.
        scope = self.scope
        while scope.parent and not scope.direct:
            scope = scope.parent
        scope.bind(node.target.id)
        self.visit(node.value)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.scope.bind(node.id)

    def visit_Attribute(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            target = node.value
            while isinstance(target, ast.Attribute):
                target = target.value
            if isinstance(target, ast.Name):
                self.scope.bind(target.id)
        self.generic_visit(node)

    def visit_Global(self, node):
        for name in node.names:
            scope = self.scope
            while scope:
                scope.bind(name)
                scope = scope.parent

    visit_Nonlocal = visit_Global

    def visit_ExceptHandler(self, node):
        self.scope.bind(node.name)
        self.generic_visit(node)

    visit_MatchAs = visit_MatchStar = visit_ExceptHandler

    def visit_MatchMapping(self, node):
        self.scope.bind(node.rest)
        self.generic_visit(node)

    def visit_ClassDef(self, node):
        outer = self.scope
        outer.bind(node.name)
        for item in node.decorator_list + node.bases + node.keywords:
            self.visit(item)
        self.scope = Scope(outer.parent if outer.cls else outer, outer.owner, node.body, node.name)
        for param in getattr(node, "type_params", ()):
            self.scope.bind(param.name)
        for item in node.body:
            self.visit(item)
        self.scope = outer

    def visit_FunctionDef(self, node):
        outer = self.scope
        owner = len(self.functions)
        if owner >= 20000:
            raise ValueError
        name = getattr(node, "name", "lambda")
        if name != "lambda":
            outer.bind(name, owner if node in outer.direct and not node.decorator_list else None)
            for item in node.decorator_list:
                self.visit(item)
            if node.returns:
                self.visit(node.returns)
        body = node.body if isinstance(node.body, list) else [node.body]
        args = node.args
        params = args.posonlyargs + args.args + args.kwonlyargs + [args.vararg, args.kwarg]
        for item in args.defaults + args.kw_defaults + [arg.annotation for arg in params if arg]:
            if item:
                self.visit(item)
        if outer.cls:
            name = outer.cls + "." + name
        if not name.isascii() or len(name) > 128:
            name = "anonymous"
        self.functions.append(dict(name=name, start=self.lines[node.lineno - 1] + node.col_offset,
                                   end=self.lines[node.end_lineno - 1] + node.end_col_offset))
        self.scope = Scope(outer.parent if outer.cls else outer, owner, body)
        for param in getattr(node, "type_params", ()):
            self.scope.bind(param.name)
        for param in params:
            if param:
                self.scope.bind(param.arg)
        for item in body:
            self.visit(item)
        self.scope = outer

    visit_AsyncFunctionDef = visit_Lambda = visit_FunctionDef

    def visit_ListComp(self, node):
        outer = self.scope
        self.visit(node.generators[0].iter)
        self.scope = Scope(outer.parent if outer.cls else outer, outer.owner)
        for i, generator in enumerate(node.generators):
            if i:
                self.visit(generator.iter)
            self.visit(generator.target)
            for condition in generator.ifs:
                self.visit(condition)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.scope = outer

    visit_DictComp = visit_SetComp = visit_GeneratorExp = visit_ListComp

    def visit_Call(self, node):
        if len(self.calls) >= 40000:
            raise ValueError
        if isinstance(node.func, ast.Name) and node.func.id in ("__import__", "exec", "eval"):
            self.partial = True
        self.calls.append((node, self.scope))
        self.generic_visit(node)

    def facts(self):
        uses, calls = [], []
        self.calls.sort(key=lambda pair: (pair[0].lineno, pair[0].col_offset))
        for node, scope in self.calls:
            if isinstance(node.func, ast.Name):
                _, target = scope.lookup(node.func.id)
                if isinstance(target, int):
                    calls.append([scope.owner, target])
            api = scope.resolve(node.func)
            if api in ("importlib.import_module", "builtins.__import__"):
                self.partial = True
            hint = api.startswith("?")
            if hint:
                api = api[1:]
            if api in ALGORITHMS:
                purpose, default = ALGORITHMS[api]
                label = algorithm(scope, node, api, default)
            elif hint and api == "AES.new":
                purpose, label = CIPHER, ""
            else:
                continue
            provider, _, method = api.rpartition(".")
            if hint:
                provider, method = "Python", api
            if len(uses) >= 20000:
                raise ValueError
            uses.append(dict(owner=scope.owner, line=node.lineno, column=node.col_offset + 1,
                             provider=provider, api=method, algorithm=label, purpose=purpose, hint=hint))
        return dict(functions=self.functions, uses=uses, calls=calls, partial=self.partial)


def scan(data):
    # Decode ourselves. Passing bytes to ast.parse would route attacker-chosen
    # PEP 263 names through Python's codec registry. Reject unsupported encodings.
    text = data.decode("utf-8")
    for line in text.split("\n", 2)[:2]:
        coding = re.match(r"^[ \t\f]*#.*?coding[:=][ \t]*([-_.a-zA-Z0-9]+)", line)
        if coding and coding[1].lower() not in ("utf-8", "utf8", "utf_8"):
            raise ValueError
    if data.count(b"\n") + data.count(b"\r") > 250000:
        raise ValueError
    tree = ast.parse(text)
    result = Index(tree, data).facts()
    return json.dumps(result, separators=(",", ":")).encode("ascii")


def main():
    if sys.version_info < (3, 9):
        return

    def limit(kind, maximum):
        soft, hard = resource.getrlimit(kind)
        size = min(n for n in (soft, hard, maximum) if n != resource.RLIM_INFINITY)
        resource.setrlimit(kind, (size, size))

    limit(resource.RLIMIT_CORE, 0)
    limit(resource.RLIMIT_CPU, 30)
    if sys.platform.startswith("linux"):
        limit(resource.RLIMIT_AS, 512 << 20)
    stream = sys.stdin.buffer
    while True:
        header = stream.read(4)
        if len(header) != 4:
            return
        size = int.from_bytes(header, "big")
        if size > 4 << 20:
            return
        data = stream.read(size)
        if len(data) != size:
            return
        try:
            reply = scan(data)
        except (SyntaxError, ValueError, RecursionError, OverflowError):
            reply = b""
        if len(reply) > 8 << 20:
            reply = b""
        sys.stdout.buffer.write(len(reply).to_bytes(4, "big") + reply)
        sys.stdout.buffer.flush()


if __name__ == "__main__":
    main()
