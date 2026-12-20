package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNPMAdvisoryMetadata(t *testing.T) {
	for _, tc := range []struct {
		name, from, to string
		ok             bool
	}{
		{"crypto-js", "4.1.1", "4.2.0", true},
		{"@noble/hashes", "1.2.3", "1.2.4", true},
		{"@private/internal", "1.2.3", "1.2.4", false},
		{"crypto-js", "4.1.1", "v4.2.0", false},
		{"crypto-js", "4.1.1", "4.1.1", false},
		{"crypto-js", "4.1.1", "4.2.0-" + strings.Repeat("private", 30), false},
	} {
		data, _ := json.Marshal(map[string]string{"advisory": "GHSA-xwcq-pm8m-c4vf", "module": tc.name, "from": tc.from, "to": tc.to})
		if _, err := advisoryMetadata(data); (err == nil) != tc.ok {
			t.Error(tc, err)
		}
	}
}
