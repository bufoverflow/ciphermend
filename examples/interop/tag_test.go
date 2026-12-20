package interop

import (
	"bytes"
	"testing"
)

func TestRawTagPreservesInputs(t *testing.T) {
	key, message := []byte("fixture key"), []byte("fixture message")
	originalKey, originalMessage := bytes.Clone(key), bytes.Clone(message)
	tag := RawTag(key, message)
	if !bytes.Equal(key, originalKey) || !bytes.Equal(message, originalMessage) {
		t.Fatal("RawTag modified an input")
	}
	if !bytes.Equal(tag, RawTag(key, message)) {
		t.Fatal("tag changed for the same inputs")
	}
}
