package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func digestMetadata() map[string]string {
	return map[string]string{"task": "digest-patch", "input": "uint8array", "algorithm": "sha256", "encoding": "hex"}
}

func TestDigestPatchRequests(t *testing.T) {
	data := digestMetadata()
	var decision string
	calls := 0
	g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
		calls++
		var body chatRequest
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		canonical, _ := json.Marshal(data)
		if len(body.Messages) != 2 || body.Messages[0].Content != digestInstruction || body.Messages[1].Content != string(canonical) {
			t.Fatal("unexpected digest prompt", body.Messages)
		}
		return chatReply(strings.Replace(answer, " Check compatibility. ", decision, 1))
	})
	for _, algorithm := range []string{"sha256", "sha384", "sha512"} {
		for _, encoding := range []string{"hex", "base64", "base64url"} {
			data["algorithm"], data["encoding"] = algorithm, encoding
			for _, prefix := range []string{"VIEW|", "VIEW|COPY|", ""} {
				decision = DeferDigest
				if prefix != "" {
					decision = prefix + strings.ToUpper(algorithm+"|"+encoding)
				}
				before := calls
				id := fmt.Sprintf("digest-%d", before)
				for range 2 {
					got, err := g.Review(t.Context(), 1, 100*quote, id, data)
					if err != nil || got.Note != decision || calls != before+1 {
						t.Fatal(got, err, calls)
					}
				}
			}
		}
	}
}

func TestDigestPatchInputGate(t *testing.T) {
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) { t.Fatal("unexpected dispatch"); return nil, nil })
	for key, value := range map[string]string{"source": "private code", "task": "other", "input": "buffer", "algorithm": "sha1", "encoding": "HEX", "path": "source.js"} {
		m := digestMetadata()
		m[key] = value
		if _, err := g.Review(t.Context(), 1, quote, "op", m); err == nil {
			t.Fatal(key)
		}
	}
	m := digestMetadata()
	delete(m, "input")
	if _, err := g.Review(t.Context(), 1, quote, "op", m); err == nil {
		t.Fatal("missing input")
	}
	if ops, err := g.Ledger.Pending(1); err != nil || len(ops) != 0 {
		t.Fatal(ops, err)
	}
}

func TestDigestPatchRejectsUnexpectedOutput(t *testing.T) {
	for _, value := range []string{"VIEW|COPY|COPY|SHA256|HEX", "VIEW|SHA256|HEX|STORE", "VIEW|SHA1|HEX", "COPY|SHA256|HEX", "VIEW|sha256|HEX", " VIEW|SHA256|HEX", "DEFER\n", "PROPOSE_DUAL_VERIFY", "VIEW|SHA256|HEX\nextra code"} {
		t.Run(value, func(t *testing.T) {
			calls := 0
			g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
				calls++
				encoded, _ := json.Marshal(value)
				return chatReply(strings.Replace(answer, `" Check compatibility. "`, string(encoded), 1))
			})
			for range 2 {
				r, err := g.Review(t.Context(), 1, quote, "op", digestMetadata())
				if err == nil || errors.Is(err, ErrPending) || r.Note != "" || calls != 1 {
					t.Fatal(r, err, calls)
				}
			}
			state, err := g.Ledger.Status(1, quote, time.Now())
			if err != nil || state.Spent != 240 || state.Reserved != 0 {
				t.Fatal(state, err)
			}
			if err := g.Ledger.DB.View(func(tx *bolt.Tx) error {
				var op Operation
				if err := get(tx, operations, key(1, "op"), &op); err != nil {
					return err
				}
				if op.Answer != "" {
					t.Fatal("cached invalid answer")
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestDigestPatchOtherAdapters(t *testing.T) {
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) {
		return chatReply(strings.Replace(message, "Check compatibility.", "VIEW|COPY|SHA256|HEX", 1))
	})
	g.Profile = messagesProfile()
	r, err := g.Review(t.Context(), 1, messageQuote, "messages", digestMetadata())
	if err != nil || r.Note != "VIEW|COPY|SHA256|HEX" {
		t.Fatal(r, err)
	}
	g = fakeGateway(t, func(*http.Request) (*http.Response, error) {
		return chatReply(`{"operation_id":"meter","model":"review","total_charge_nanos":10,"note":"VIEW|SHA256|HEX","investigation":true}`)
	})
	g.Profile = Profile{URL: "https://example.invalid", MaxCharge: 20, Name: "review"}
	r, err = g.Review(t.Context(), 1, 20, "meter", digestMetadata())
	if err == nil || r.Note != "" || r.Investigation {
		t.Fatal(r, err)
	}
}
