package impact

import (
	"encoding/binary"
	"regexp"
	"strings"
)

// Require a field boundary so signature_count, token_hash and tokenizer do
// not become evidence that a migration fits a storage column.
var (
	camelBoundary = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	fieldSuffix   = regexp.MustCompile(`(?:^|[_-])(sig|signature|token|jwt|jws|authorization)(?:[_-](hex|base16|base64|b64|base64url|b64url|bytes|raw|value|data))?$`)
)

func fieldShape(name string) (bool, string, bool) {
	if len(name) > 256 {
		return false, "", false
	}
	name = strings.ToLower(camelBoundary.ReplaceAllString(name, "${1}_${2}"))
	m := fieldSuffix.FindStringSubmatch(name)
	if m == nil {
		return false, "", false
	}
	enc := ""
	switch m[2] {
	case "hex", "base16":
		enc = "hex"
	case "base64", "b64":
		enc = "base64"
	case "base64url", "b64url":
		enc = "base64url"
	}
	return true, enc, m[1] != "sig" && m[1] != "signature"
}

func (s *ScanResult) addField(name string, line int, kind string, limit, tag int64, encoding string, token bool) {
	n := len(s.Constraints)
	s.add(name, line, kind, limit, tag)
	if n < len(s.Constraints) {
		s.Constraints[n].Encoding = encoding
		s.Constraints[n].Token = token
	}
}

func (c Constraint) encoded(s Sizes) int64 {
	switch c.Encoding {
	case "base64":
		return s.Base64
	case "hex":
		return s.Hex
	case "base64url":
		return s.Base64URL
	case "unknown":
		return 0
	}
	switch c.Kind {
	case sqlBinary, protoRaw, body, mtu:
		return s.Raw
	case apiBase64:
		return s.Base64
	case sqlText, protoText, apiText, header:
		return s.Base64URL
	}
	return 0
}

// Include one protobuf tag and length prefix, excluding the containing message.
// The validator limit applies to the value before wire framing.
func (c Constraint) wire(n int64) int64 {
	if n <= 0 || c.Field <= 0 || (c.Kind != protoRaw && c.Kind != protoText) {
		return 0
	}
	return n + int64(len(binary.AppendUvarint(nil, uint64(c.Field)<<3|2))+len(binary.AppendUvarint(nil, uint64(n))))
}

func (c Constraint) check(before, after, rollout Sizes, pair bool) Check {
	k := Check{Constraint: c, Before: c.encoded(before), Target: c.encoded(after), Required: c.encoded(rollout), Result: "unknown", Unit: "bytes"}
	if c.Kind == sqlText || c.Kind == apiText || c.Kind == apiBase64 {
		k.Unit = "characters"
	}
	if k.Before > 0 && k.Target > 0 {
		delta := k.Target - k.Before
		k.TargetDelta = &delta
		if pair {
			k.Separate = k.Before + k.Target
		}
	}
	k.WireBytes = c.wire(k.Required)
	if k.Required == 0 {
		k.Reason = "Unknown width or unsupported encoding."
		return k
	}
	if c.Kind == header {
		// Illustrative minimum for a compact bearer value with two separators.
		// Protected fields, payload, claims and HTTP framing remain unknown.
		k.BearerFloor = rollout.Base64URL + int64(len("Bearer .."))
	}
	// A token may contain much more than the signature itself. Even a
	// sufficiently wide binary token column cannot demonstrate a local fit.
	exact := (c.Kind == sqlBinary || c.Kind == protoRaw) && c.Encoding == "" && !c.Token
	switch {
	case c.Limit <= 0:
		k.Result, k.Reason = "review", "No supported positive literal limit."
	case k.Required > c.Limit:
		k.Result, k.Reason = "likely over limit", "Estimated value exceeds the literal limit."
		if exact {
			k.Result = "exceeds"
		}
	case exact:
		k.Result, k.Reason = "fits field", "Raw value fits this field only."
	case k.Separate > c.Limit:
		k.Result, k.Reason = "review", "Separate encodings exceed the limit."
	case k.BearerFloor > c.Limit:
		k.Result, k.Reason = "review", "A compact bearer value would exceed the limit."
	default:
		k.Result, k.Reason = "review", "Confirm encoding, framing and the complete payload."
	}
	return k
}
