package inventory

import (
	"bytes"
	"context"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/grafana/sobek/file"
	"golang.org/x/net/html"
)

// A script element is not necessarily JavaScript. Never treat inline JSON,
// templates, import maps or the text of a script with src as executable code.
func scriptKind(z *html.Tokenizer, more bool) (typ string, external bool) {
	var language string
	var hasType, hasLanguage bool
	for more {
		key, value, next := z.TagAttr()
		more = next
		switch string(key) {
		case "src":
			return "", true
		case "type":
			if !hasType {
				typ = strings.ToLower(strings.TrimSpace(string(value)))
				hasType = true
			}
		case "language":
			if !hasLanguage {
				language = strings.ToLower(strings.TrimSpace(string(value)))
				hasLanguage = true
			}
		}
	}
	if !hasType && language != "" {
		typ = "text/" + language
	}
	switch typ {
	case "module":
		return "module", false
	case "", "application/javascript", "application/ecmascript", "application/x-ecmascript", "application/x-javascript",
		"text/javascript", "text/ecmascript", "text/x-javascript", "text/x-ecmascript", "text/jscript", "text/livescript",
		"text/javascript1.0", "text/javascript1.1", "text/javascript1.2", "text/javascript1.3", "text/javascript1.4", "text/javascript1.5":
		return "classic", false
	}
	return "", false
}

// The tokenizer partitions the original bytes into raw tokens. Use those
// offsets for the script body so CRLF, attributes and script text retain their
// source positions. No HTML link, script src or source map is ever loaded.
func (r *Report) htmlSource(ctx context.Context, name string, data []byte) error {
	if !utf8.Valid(data) {
		r.Gaps = append(r.Gaps, name+": unsupported HTML encoding")
		return errJS
	}
	z := html.NewTokenizer(bytes.NewReader(data))
	z.SetMaxBuf(maxJSFile + 1)
	page := file.NewFile(name, string(data), 1)
	offset, templates, scripts, total := 0, 0, 0, 0
	var kind string
	var failure error
	var skippedExternal bool
	r.Gaps = append(r.Gaps, "HTML inventory covers inline JavaScript per script. Event attributes, cross-script bindings and generated markup are unevaluated.")
	for tokens := 0; tokens < 80_000; tokens++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		t := z.Next()
		start := offset
		offset += len(z.Raw())
		switch t {
		case html.ErrorToken:
			if z.Err() == io.EOF {
				return failure
			}
			r.Gaps = append(r.Gaps, name+": HTML tokenizer limit or invalid input")
			return errJS
		case html.StartTagToken, html.SelfClosingTagToken:
			tag, more := z.TagName()
			switch string(tag) {
			case "template":
				templates++
			case "script":
				if templates != 0 {
					continue
				}
				var external bool
				kind, external = scriptKind(z, more)
				if external && !skippedExternal {
					skippedExternal = true
					r.Gaps = append(r.Gaps, name+": external script references are not followed")
				}
			}
		case html.EndTagToken:
			tag, _ := z.TagName()
			switch string(tag) {
			case "template":
				if templates > 0 {
					templates--
				}
			case "script":
				kind = ""
			}
		case html.TextToken:
			if kind == "" {
				continue
			}
			scripts++
			total += offset - start
			if scripts > 128 || total > 1<<20 || len(r.Uses) >= maxEntries {
				r.Gaps = append(r.Gaps, name+": inline JavaScript scan limit reached")
				return errJS
			}
			pos := page.Position(start)
			first := len(r.Uses)
			if err := r.javascript(ctx, name, data[start:offset], jsOptions{module: kind == "module", inline: true, offset: start}); err != nil {
				failure = err
			}
			for i := first; i < len(r.Uses); i++ {
				u := &r.Uses[i]
				if u.Line == 1 {
					u.Column += pos.Column - 1
				}
				u.Line += pos.Line - 1
			}
			kind = ""
		}
	}
	r.Gaps = append(r.Gaps, name+": HTML token limit reached")
	return errJS
}
