package inventory

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func jsUses(t *testing.T, filename, source string) []Use {
	t.Helper()
	root := t.TempDir()
	write(t, root, filename, source)
	r := scan(t, root, Options{})
	if r.Coverage.Completed != 1 || len(r.Findings) != 0 {
		t.Fatalf("unexpected scan: %+v", r)
	}
	for _, u := range r.Uses {
		if u.Language != "JavaScript" || !strings.Contains(u.Evidence, "JavaScript AST") || u.Path != filename || u.Line < 1 || u.Column < 1 {
			t.Errorf("incomplete JS origin: %+v", u)
		}
	}
	report, _ := json.Marshal(r)
	bom, err := CBOM(r)
	if err != nil || bytes.Contains(report, []byte("PRIVATE")) || bytes.Contains(bom, []byte("PRIVATE")) {
		t.Fatal("invalid or sensitive inventory export")
	}
	return r.Uses
}

func TestJSESMAndConsumers(t *testing.T) {
	uses := jsUses(t, "worker.mjs", `import core, {createHmac as tag, webcrypto as web} from "node:crypto";
import * as legacy from 'crypto';
import {createHash as other} from 'app-helpers';
export const checksum = input => core.createHash("SHA256").update(input).digest();
export async function mac(key) {
  const m = tag("sha384", "PRIVATE-KEY");
  return web.subtle.sign({ name: 'HMAC', hash: {name: 'SHA-512'} }, key, m);
}
class Box { seal() { return legacy.createCipheriv('aes-256-gcm', key, iv); } }
other("sha1");
`)
	want := []struct {
		api, algorithm, consumer string
		line                     int
	}{
		{"createHash", "SHA-256", "checksum", 4},
		{"createHmac", "HMAC-SHA-384", "mac", 6},
		{"subtle.sign", "HMAC-SHA-512", "mac", 7},
		{"createCipheriv", "AES-256-GCM", "seal", 9},
	}
	if len(uses) != len(want) {
		t.Fatalf("unexpected uses %+v", uses)
	}
	for i, u := range uses {
		w := want[i]
		if u.API != w.api || u.Algorithm != w.algorithm || u.Provider != "node:crypto" || u.Line != w.line || u.Consumer != w.consumer {
			t.Errorf("%d: %+v", i, u)
		}
	}
	if uses[0].Purpose != "hash (intent unknown)" || uses[1].Column != 13 {
		t.Fatal(uses)
	}
}

func TestJSCommonJSBindings(t *testing.T) {
	uses := jsUses(t, "service.cjs", `const {createHash: digest, randomBytes, webcrypto: { subtle: {digest: webHash} }} = require('crypto');
const kdf = require('node:crypto').pbkdf2Sync;
const cryptoLib = require("node:crypto");
const other = require("./crypto");
function session() {
  digest("sha1");
  randomBytes(32);
  webHash({name: "SHA-384"}, bytes);
  kdf("PRIVATE", salt, 10, 32, "sha256");
  cryptoLib["createHmac"]("sha512", key);
  require("node:crypto").createHash("md5");
  other.createHash("sha256");
}
`)
	if len(uses) != 6 {
		t.Fatalf("unexpected CommonJS uses %+v", uses)
	}
	for i, alg := range []string{"SHA-1", "", "SHA-384", "PBKDF2-HMAC-SHA-256", "HMAC-SHA-512", "MD5"} {
		if u := uses[i]; u.Consumer != "session" || u.Provider != "node:crypto" || u.Algorithm != alg {
			t.Errorf("%d: %+v", i, u)
		}
	}
}

func TestJSBrowserCrypto(t *testing.T) {
	uses := jsUses(t, "page.js", `const wc = window.crypto;
const {subtle: sub} = globalThis.crypto;
const sign = () => sub?.sign({name:'ECDSA', hash:'SHA-256'}, key, msg);
wc.subtle.generateKey({name:"AES-GCM",length:256}, false, ['encrypt']);
crypto.subtle.deriveBits({ name:'PBKDF2', hash: 'SHA-256', salt:'PRIVATE-SALT'}, key, size);
self.crypto.getRandomValues(random);
window.crypto.subtle.encrypt({name:'AES-GCM', iv:'PRIVATE-IV'}, key, data);
crypto.subtle.importKey('raw', "PRIVATE-KEY", {name:'HMAC', hash:'SHA-256'}, false, ['sign']);
crypto.subtle.digest('SHA-256', data);
//# sourceMappingURL=/PRIVATE-path.map
`)
	if len(uses) != 7 {
		t.Fatalf("unexpected browser uses %+v", uses)
	}
	for i, alg := range []string{"ECDSA-SHA-256", "AES-256-GCM", "PBKDF2-HMAC-SHA-256", "", "AES-GCM", "HMAC-SHA-256", "SHA-256"} {
		if u := uses[i]; u.Provider != "Web Crypto" || u.Algorithm != alg {
			t.Errorf("%d: %+v", i, u)
		}
	}
}

func TestJSShadowingAndReassignment(t *testing.T) {
	uses := jsUses(t, "scopes.js", `import { createHash as hash } from 'crypto';
function call(hash) { hash("md5"); }
function local(crypto) {crypto.subtle.digest('SHA-256', bytes)}
function hoisted() { hash('MD5'); if (ok) {var hash = fake} }
function f(require) { require("crypto").createHash("md5"); }
function destructured({hash}, [window]) { hash('md5'); window.crypto.randomUUID() }
{hash('md5'); const hash = fake}
try {} catch (hash) { hash('md5') }
for (let hash of arr) {hash('md5')}
let c = require('crypto'); c = fake; c.createHash('md5')
const myCrypto = require('helpers'); myCrypto.createHmac('md5',key);
const example = "crypto.subtle.encrypt('AES-CBC')";
const pattern = /crypto.subtle.sign\('Ed25519'\)/;
// hash('md5')
hash("sha256");
`)
	if len(uses) != 1 || uses[0].Algorithm != "SHA-256" {
		t.Fatalf("shadowing or false detection: %+v", uses)
	}
}

func TestJSDynamicAndUnknown(t *testing.T) {
	uses := jsUses(t, "dynamic.jsx", `const {createHmac: h} = require("crypto");
h(algorithm, "PRIVATE-KEY");
h('PRIVATE-ALGORITHM', 'sha1');
h("sha" + suffix, key);
crypto.subtle.digest({name: preferred}, data);
crypto.subtle.digest({ name:'SHA-256', ...overrides }, data);
crypto.subtle.digest({ name:'SHA-256', name:'md5' }, data);
crypto.subtle[method]('sha256', data);
require(moduleName).createHash("md5");
const ref=ref; ref("sha256");
`)
	if len(uses) != 6 {
		t.Fatal(uses)
	}
	for _, u := range uses {
		if u.Algorithm != "" {
			t.Fatal("guessed dynamic argument", u)
		}
	}
}

func TestJSUnsupportedAndBounded(t *testing.T) {
	root := t.TempDir()
	write(t, root, "bad.js", "crypto.randomUUID(); const PRIVATE = (")
	write(t, root, "component.jsx", "export const page = <Page token='PRIVATE'>{crypto.randomUUID()}</Page>")
	write(t, root, "deep.js", strings.Repeat("(", maxJSDepth+1)+"crypto.randomUUID()"+strings.Repeat(")", maxJSDepth+1))
	write(t, root, "huge.js", strings.Repeat(" ", maxJSFile+1))
	write(t, root, "client.ts", "import {createHash} from 'node:crypto'; const x: unknown = createHash('sha256');")
	r := scan(t, root, Options{})
	if len(r.Uses) != 1 || r.Uses[0].Path != "client.ts" || !strings.Contains(r.Uses[0].Evidence, "TypeScript AST") || r.Coverage.Failed != 4 || r.Coverage.Completed != 1 {
		t.Fatal(r)
	}
	gaps := strings.Join(r.Gaps, "\n")
	if strings.Contains(gaps, "PRIVATE") || !strings.Contains(gaps, "JSX") || !strings.Contains(gaps, "parser limits") {
		t.Fatal(gaps)
	}
}

func TestJSCryptoJSPackage(t *testing.T) {
	uses := jsUses(t, "adopter.js", `import CryptoJS from 'crypto-js';
import {HmacSHA512 as tag} from 'crypto-js';
import sha from 'crypto-js/sha256';
const { SHA256, MD5: digest, AES: cipher } = require("crypto-js");
function mac(data) { return CryptoJS.HmacSHA256(data, "PRIVATE-KEY"); }
exports.contentId = data => SHA256(data);
cipher.encrypt("PRIVATE-DATA","PRIVATE-PASS");
digest("PRIVATE-BODY");
tag(msg,key);
sha(msg);
require('crypto-js/hmac-sha384')(msg, key);
require('crypto-js/aes').decrypt(data, key);
CryptoJS.PBKDF2(password, salt);
function fake(CryptoJS, SHA256) {
  CryptoJS.HmacSHA256(data,key);
  SHA256("PRIVATE");
}
require('./crypto-js').SHA256(key);
require('crypto-js-fake').AES.encrypt(data,key);
`)
	want := []string{"HMAC-SHA-256", "SHA-256", "AES", "MD5", "HMAC-SHA-512", "SHA-256", "HMAC-SHA-384", "AES", "PBKDF2"}
	if len(uses) != len(want) {
		t.Fatalf("unexpected crypto-js calls %+v", uses)
	}
	for i, u := range uses {
		if u.Provider != "crypto-js" || u.Algorithm != want[i] {
			t.Errorf("use %d: %+v", i, u)
		}
	}
	if uses[0].Consumer != "mac" || uses[0].Purpose != "message authentication" || uses[1].Consumer != "contentId" || uses[1].Purpose != "hash (intent unknown)" || uses[2].API != "AES.encrypt" {
		t.Fatal(uses)
	}
}

func TestJSComputedConsumerNamesStayPrivate(t *testing.T) {
	uses := jsUses(t, "computed.js", `class Worker {
  [PRIVATE]() { return crypto.randomUUID() }
  ["PRIVATE"] = () => crypto.randomUUID()
  "PRIVATE"() { return crypto.randomUUID() }
}
const handlers = {
  [PRIVATE]: () => crypto.randomUUID(),
  "PRIVATE": () => crypto.randomUUID()
};`)
	if len(uses) != 5 {
		t.Fatal(uses)
	}
	for _, u := range uses {
		if u.Consumer != "anonymous function" {
			t.Errorf("unexpected consumer %q", u.Consumer)
		}
	}
}

func TestJSWebCryptoKeyArguments(t *testing.T) {
	uses := jsUses(t, "keys.js", `const { subtle } = crypto;
subtle.importKey('raw', 'AES-CTR', {name:'AES-GCM'}, false, []);
subtle.wrapKey('raw', material, 'AES-CBC', {name:'AES-KW'});
subtle.unwrapKey('raw', 'PRIVATE', 'AES-CTR', 'AES-KW', 'AES-GCM', false, []);
subtle.exportKey('AES-CTR', 'PRIVATE');
subtle.wrapKey('raw', ...keys, 'AES-KW', 'AES-CBC');`)
	want := []string{"AES-GCM", "AES-KW", "AES-KW", "", ""}
	if len(uses) != len(want) {
		t.Fatal(uses)
	}
	for i, u := range uses {
		if u.Algorithm != want[i] || u.Purpose != "key handling" {
			t.Errorf("unexpected key operation %d: %+v", i, u)
		}
	}
}
