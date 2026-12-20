package inventory

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestHTMLInlineScriptOrigins(t *testing.T) {
	source := `<!doctype html>
<!-- <script>crypto.randomUUID()</script> -->
<div data-js="crypto.randomUUID()" onclick="crypto.randomUUID()"></div>
<script type="application/json">crypto.randomUUID()</script>
<script type="importmap">{"imports":{"foo":"PRIVATE"}}</script>
<script language="vbscript">crypto.randomUUID()</script>
<script src="https://example.invalid/PRIVATE">crypto.randomUUID()</script>
<script SRC>crypto.randomUUID()</script>
<template><script>crypto.randomUUID()</script></template>
<textarea><script>crypto.randomUUID()</script></textarea>
<noscript><script>crypto.randomUUID()</script></noscript>
<SCRIPT type=" Text/JavaScript ">window.crypto.randomUUID();</SCRIPT>
<script nonce="PRIVATE" type=module>
 const {subtle: api} = globalThis.crypto;
 export async function digest(input) {
   return api.digest({name: "SHA-256"}, input);
 }
 // crypto.randomUUID()
</script>
<script>const crypto = mock; crypto.randomUUID();</script>
<script>require("crypto").createHash("md5")</script>
<p>test</p><script>crypto.getRandomValues(buf)</script>
`
	uses := jsUses(t, "index.html", strings.ReplaceAll(source, "\n", "\r\n"))
	if len(uses) != 3 {
		t.Fatalf("unexpected inline uses %+v", uses)
	}
	for i, w := range []struct {
		line                           int
		text, api, algorithm, consumer string
	}{
		{12, "window.crypto", "randomUUID", "", "inline script"},
		{16, "api.digest", "subtle.digest", "SHA-256", "digest"},
		{22, "crypto.getRandomValues", "getRandomValues", "", "inline script"},
	} {
		col := 1 + strings.Index(strings.Split(source, "\n")[w.line-1], w.text)
		u := uses[i]
		if u.Line != w.line || u.Column != col || u.API != w.api || u.Algorithm != w.algorithm || u.Consumer != w.consumer || u.Provider != "Web Crypto" || !strings.Contains(u.Evidence, "inline HTML") {
			t.Errorf("unexpected inline origin %+v, want line %d column %d", u, w.line, col)
		}
	}
}

func TestHTMLPartialCoverage(t *testing.T) {
	root := t.TempDir()
	write(t, root, "page.htm", `<script src="/PRIVATE-url.js"></script>
<script>const token = 'PRIVATE-invalid</script>
<script>crypto.subtle.digest('SHA-512', value)</script>`)
	r := scan(t, root, Options{})
	if r.Coverage.Failed != 1 || len(r.Uses) != 1 || r.Uses[0].Line != 3 || r.Uses[0].Algorithm != "SHA-512" {
		t.Fatal(r)
	}
	gaps := strings.Join(r.Gaps, "\n")
	if strings.Contains(gaps, "PRIVATE") || !strings.Contains(gaps, "external script") || !strings.Contains(gaps, "invalid JavaScript") {
		t.Fatal(gaps)
	}
}

func TestHTMLBudgetAndCancellation(t *testing.T) {
	var r Report
	many := []byte(strings.Repeat("<script>crypto.randomUUID()</script>", 129))
	if err := r.htmlSource(t.Context(), "large.html", many); err == nil || len(r.Uses) != 128 {
		t.Fatal("expected bounded HTML work", err, len(r.Uses))
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(r.htmlSource(ctx, "page.html", many), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}
