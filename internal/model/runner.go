package model

import (
	"bytes"
	"errors"
	"net/http"
)

// ValidReviewRequest binds a metered request to the same canonical metadata
// and fixed instruction as Gateway.Review. The adapter must also restrict the
// allowed tasks, model, destination and charge bound.
func ValidReviewRequest(r Request) bool {
	data, prompt, err := reviewInput(r.Context)
	return err == nil && prompt == r.Instruction && bytes.Equal(data, r.Context)
}

// CheckCompletionRoute lets a local adapter enforce the gateway's routing
// rules before translating a completion to a metered receipt.
func (p Profile) CheckCompletionRoute(headers http.Header, raw []byte) error {
	if !unambiguous(raw) {
		return errors.New("invalid completion JSON")
	}
	return p.inspectRoute(headers, raw).err()
}
