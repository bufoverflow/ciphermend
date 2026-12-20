package inventory

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

var errNPMJSON = errors.New("malformed, duplicate or oversized npm JSON")

type npmObject map[string]any

func (o npmObject) object(key string) npmObject {
	v, _ := o[key].(npmObject)
	return v
}
func (o npmObject) text(key string) string {
	v, _ := o[key].(string)
	return v
}
func (o npmObject) has(keys ...string) bool {
	for _, k := range keys {
		if _, ok := o[k]; ok {
			return true
		}
	}
	return false
}

// npmJSON rejects ambiguous duplicate keys, including escaped equivalents.
// When edits are supplied it replaces only the selected string tokens. This
// keeps whitespace, ordering, script bodies and unrelated metadata intact.
func npmJSON(data []byte, edits map[string]string) (npmObject, []byte, error) {
	if len(data) > maxFile || !utf8.Valid(data) {
		return nil, nil, errNPMJSON
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var out bytes.Buffer
	var cursor int64
	count, applied := 0, 0
	var value func(string, int) (any, error)
	value = func(key string, depth int) (any, error) {
		count++
		if depth > 64 || count > 250000 {
			return nil, errNPMJSON
		}
		start := dec.InputOffset()
		token, err := dec.Token()
		if err != nil {
			return nil, errNPMJSON
		}
		switch token {
		case json.Delim('{'):
			o := npmObject{}
			for dec.More() {
				raw, err := dec.Token()
				k, ok := raw.(string)
				if err != nil || !ok || strings.ContainsRune(k, 0) || o.has(k) {
					return nil, errNPMJSON
				}
				child := "\x01"
				if len(edits) > 0 && len(key)+len(k) < 1024 && key != "\x01" {
					child = key + "\x00" + k
				}
				o[k], err = value(child, depth+1)
				if err != nil {
					return nil, err
				}
			}
			if close, err := dec.Token(); err != nil || close != json.Delim('}') {
				return nil, errNPMJSON
			}
			return o, nil
		case json.Delim('['):
			var a []any
			for dec.More() {
				v, err := value("\x01", depth+1)
				if err != nil {
					return nil, err
				}
				a = append(a, v)
			}
			if close, err := dec.Token(); err != nil || close != json.Delim(']') {
				return nil, errNPMJSON
			}
			return a, nil
		}
		if replacement, ok := edits[key]; ok {
			if _, isString := token.(string); !isString {
				return nil, errNPMJSON
			}
			end := dec.InputOffset()
			first := bytes.IndexByte(data[start:end], '"')
			if first < 0 {
				return nil, errNPMJSON
			}
			out.Write(data[cursor : start+int64(first)])
			encoded, _ := json.Marshal(replacement)
			out.Write(encoded)
			cursor = end
			applied++
		}
		return token, nil
	}
	v, err := value("", 0)
	o, ok := v.(npmObject)
	if err != nil || !ok || applied != len(edits) {
		return nil, nil, errNPMJSON
	}
	if _, err = dec.Token(); err != io.EOF {
		return nil, nil, errNPMJSON
	}
	if len(edits) == 0 {
		return o, data, nil
	}
	out.Write(data[cursor:])
	return o, out.Bytes(), nil
}
