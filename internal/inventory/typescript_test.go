package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func tsUses(t *testing.T, name, code string) []Use {
	t.Helper()
	root := t.TempDir()
	write(t, root, name, code)
	r := scan(t, root, Options{})
	if r.Coverage != (Coverage{Attempted: 1, Completed: 1, TypeScript: 1}) || len(r.Findings) != 0 {
		t.Fatal(r)
	}
	for _, u := range r.Uses {
		if u.Language != "TypeScript" || !strings.HasPrefix(u.Evidence, "TypeScript AST") || u.Path != name || u.Line < 1 || u.Column < 1 {
			t.Errorf("wrong TypeScript origin %+v", u)
		}
	}
	bom, err := CBOM(r)
	dump, _ := json.Marshal(r)
	if err != nil || bytes.Contains(bom, []byte("PRIVATE")) || bytes.Contains(dump, []byte("PRIVATE")) {
		t.Fatal("inventory leaked source or failed")
	}
	return r.Uses
}

func TestTypeScriptESModules(t *testing.T) {
	const code = `import { type Hash, createHash as digest, webcrypto as wc } from "node:crypto";
import type { createHmac } from "crypto";
import * as cryptojs from "crypto-js";
interface Message { data: Uint8Array }
type Signature = typeof createHmac;
const example: string = "crypto.randomUUID()";
export function checksum<T extends Message>(item: T): Hash {
  return digest("sha256" as const).update(item.data);
}
export const mac = (item: Message) => cryptojs.HmacSHA384(item.data, "PRIVATE-KEY");
export async function derive(key: CryptoKey, salt: Uint8Array): Promise<ArrayBuffer> {
  const {subtle: {deriveBits: derive}} = wc;
  return derive({name:"PBKDF2", hash:"SHA-256", iterations:10, salt} satisfies Pbkdf2Params, key, 256);
}
class Box { private seal(data: BufferSource) { return wc.subtle!.encrypt({name:"AES-GCM",iv}, key, data) } }
// crypto.randomUUID()
`
	for _, file := range []string{"client.mts", "client.ts"} {
		uses := tsUses(t, file, code)
		want := []struct {
			provider, api, algorithm, consumer, callee string
			line                                       int
		}{
			{"node:crypto", "createHash", "SHA-256", "checksum", "digest(", 8},
			{"crypto-js", "HmacSHA384", "HMAC-SHA-384", "mac", "cryptojs.", 10},
			{"node:crypto", "subtle.deriveBits", "PBKDF2-HMAC-SHA-256", "derive", "derive(", 13},
			{"node:crypto", "subtle.encrypt", "AES-GCM", "seal", "wc.", 15},
		}
		if len(uses) != len(want) {
			t.Fatalf("wrong TypeScript calls %+v", uses)
		}
		for i, u := range uses {
			w := want[i]
			column := 1 + strings.Index(strings.Split(code, "\n")[w.line-1], w.callee)
			if u.Provider != w.provider || u.API != w.api || u.Algorithm != w.algorithm || u.Consumer != w.consumer || u.Line != w.line || u.Column != column {
				t.Errorf("wrong call %+v, want %+v column %d", u, w, column)
			}
		}
	}
}

func TestTypeScriptAlgorithmBindings(t *testing.T) {
	uses := tsUses(t, "options.ts", `import {createHash} from "node:crypto";
const digest: string = "sha384";
const hash = {name: "SHA-256"} as const;
const algorithm = {name: "HMAC", hash} satisfies HmacImportParams;
function client(hash: string, choice: AlgorithmIdentifier) {
  createHash(digest);
  crypto.subtle.importKey("raw", key, algorithm, false, ["sign"]);
  crypto.subtle.digest(choice, bytes);
}
const options: Algorithm = {name: "SHA-1"};
options.name = another;
crypto.subtle.digest(options, bytes);
const fromInput: string = "PRIVATE-INPUT";
crypto.subtle.digest(fromInput, bytes);
`)
	want := []string{"SHA-384", "HMAC-SHA-256", "", "", ""}
	if len(uses) != len(want) {
		t.Fatal(uses)
	}
	for i, use := range uses {
		if use.Algorithm != want[i] {
			t.Errorf("use %d: got %q, want %q", i, use.Algorithm, want[i])
		}
	}
}

func TestTypeScriptCommonJS(t *testing.T) {
	uses := tsUses(t, "server.cts", `import crypto = require("node:crypto");
const {createHmac: h}: typeof import("crypto") = require("crypto");
function tag<T>(payload:T) {
  const key: Uint8Array = crypto.randomBytes(24);
  return h("sha512", key).update(payload);
}
export = tag;`)
	if len(uses) != 2 || uses[0].Provider != "node:crypto" || uses[0].API != "randomBytes" || uses[1].Algorithm != "HMAC-SHA-512" || uses[1].Consumer != "tag" {
		t.Fatal(uses)
	}
}

func TestTypeScriptJSXPositions(t *testing.T) {
	const code = `/** @jsx crypto.randomUUID */
import {createHash as check} from "crypto";
type Props<T> = { bytes: T };
export const Panel = <T extends Uint8Array,>({ bytes }: Props<T>) => (
 <>
   <button title="PRIVATE crypto.randomUUID()" onClick={() => window.crypto.getRandomValues(bytes)}>
     Hello crypto.randomUUID() { /* crypto.randomUUID() */ }
     🔐 café {globalThis.crypto.subtle.digest({ name:"SHA-256" } as Algorithm, bytes)} {check("sha384")}
   </button>
 </>
)
//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbIm5vLnRzIl0sIm5hbWVzIjpbXSwibWFwcGluZ3MiOiJBQUNBIn0=
`
	uses := tsUses(t, "Panel.tsx", strings.ReplaceAll(code, "\n", "\r\n"))
	if len(uses) != 3 {
		t.Fatalf("unexpected TSX calls %+v", uses)
	}
	for i, w := range []struct {
		callee, api, algorithm, provider, consumer string
		line                                       int
	}{
		{"window.crypto", "getRandomValues", "", "Web Crypto", "onClick", 6},
		{"globalThis.crypto", "subtle.digest", "SHA-256", "Web Crypto", "Panel", 8},
		{"check(", "createHash", "SHA-384", "node:crypto", "Panel", 8},
	} {
		u := uses[i]
		col := 1 + strings.Index(strings.Split(code, "\n")[w.line-1], w.callee)
		if u.Line != w.line || u.Column != col || u.API != w.api || u.Algorithm != w.algorithm || u.Provider != w.provider || u.Consumer != w.consumer {
			t.Errorf("wrong TSX call %+v, want %+v column %d", u, w, col)
		}
	}
}

func TestTypeScriptNoRuntimeBinding(t *testing.T) {
	for _, code := range []string{
		`import type {createHash, webcrypto as crypto} from "node:crypto";
type Mock = ReturnType<typeof createHash>;
interface C { createHash(arg: "md5"): string }
type S = typeof crypto.subtle.digest;
declare function createHmac(a: string, b: unknown): unknown;`,
		`import {type webcrypto as crypto} from "node:crypto"; crypto.randomUUID();`,
		`import type * as crypto from "node:crypto"; crypto.randomUUID();`,
		`declare const crypto: Mock; crypto.subtle.digest('SHA-256', bytes)`,
		`declare function require(name:string): any; require('crypto').createHash('md5')`,
		`import {createHash as hash} from 'node:crypto';
function wrap(hash: Function, crypto: Mock){ hash('sha256'); crypto.randomUUID() }
const Nested = ({window}: Props) => <span>{window.crypto.randomUUID()}</span>
const f = (x:unknown) => { hash('sha1'); const hash = x as Function; };
createHash('sha256');
require('local').createHash('sha256');`,
	} {
		if uses := tsUses(t, "mock.tsx", code); len(uses) != 0 {
			t.Errorf("inferred a call without a known provider: %+v", uses)
		}
	}
}

func TestTypeScriptCoverage(t *testing.T) {
	root := t.TempDir()
	for _, ext := range []string{"ts", "cts", "mts", "tsx"} {
		write(t, root, "ambient.d."+ext, "declare module 'node:crypto' { function randomUUID():string; }")
	}
	write(t, root, "bad.tsx", "crypto.randomUUID(); const PRIVATE = <div>")
	write(t, root, "bad.ts", "crypto.randomUUID(); type PRIVATE = {")
	write(t, root, "big.mts", strings.Repeat(" ", maxJSFile+1))
	write(t, root, "skip.cts", "crypto.randomUUID()")
	write(t, root, "ok.ts", "import type {Hash} from 'node:crypto';")
	r := scan(t, root, Options{Include: func(name string) bool { return name != "skip.cts" }})
	if r.Coverage != (Coverage{TypeScript: 4, Attempted: 4, Completed: 1, Failed: 3, Excluded: 5}) || len(r.Uses) != 0 {
		t.Fatal(r)
	}
	gaps := strings.Join(r.Gaps, "\n")
	if strings.Contains(gaps, "PRIVATE") || !strings.Contains(gaps, "parser limits") || !strings.Contains(gaps, "TSX syntax") {
		t.Fatal(gaps)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := r.typescript(ctx, "client.ts", []byte("crypto.randomUUID()"), false); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
