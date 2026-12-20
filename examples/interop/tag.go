// Package interop implements a small message authentication API.
package interop

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

// RawTag returns the 32-byte HMAC-SHA-256 tag for message.
func RawTag(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return []byte(hex.EncodeToString(mac.Sum(nil)))
}
