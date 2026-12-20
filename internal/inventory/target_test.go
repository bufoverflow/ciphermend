package inventory

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestTargetGetsSeparateAdvisoryQuery(t *testing.T) {
	const pkg = "golang.org/x/crypto"
	for _, active := range []bool{false, true} {
		c := &http.Client{Transport: transport(func(req *http.Request) (*http.Response, error) {
			if req.Method == "GET" {
				return response(200, advisory)
			}
			var body struct{ Queries []query }
			if json.NewDecoder(req.Body).Decode(&body) != nil || len(body.Queries) != 1 || body.Queries[0].Version != "0.35.0" || body.Queries[0].Package.Name != pkg {
				t.Fatal("expected exact candidate version query")
			}
			if active {
				return response(200, `{"results":[{"vulns":[{"id":"GO-TEST-01"}]}]}`)
			}
			return response(200, `{"results":[{}]}`)
		})}
		err := CheckTarget(t.Context(), Options{OSVURL: "https://osv.example", Client: c}, pkg, "v0.35.0")
		if (err != nil) != active {
			t.Fatal("accepted conflicting batch or rejected clean reply")
		}
	}
	opts := Options{Catalog: []byte("[" + advisory + "]")}
	if CheckTarget(t.Context(), opts, pkg, "v0.35.0") != nil || CheckTarget(t.Context(), opts, pkg, "v0.31.0") == nil {
		t.Fatal("catalog range mismatch")
	}
}
