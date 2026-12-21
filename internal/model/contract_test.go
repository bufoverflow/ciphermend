package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func tagInput() map[string]string {
	return map[string]string{"task": "go-raw-tag", "algorithm": "hmac-sha256", "encoding": "raw", "input": "bytes"}
}

func verifyInput(kind, program, algorithm, encoding string) map[string]string {
	return map[string]string{"task": "verify-contract", "kind": kind, "algorithm": algorithm, "encoding": encoding, "program": program}
}

func TestTypedContractInputs(t *testing.T) {
	for _, algorithm := range []string{"sha256", "sha384", "sha512"} {
		for _, encoding := range []string{"hex", "base64", "base64url"} {
			for _, prefix := range []string{"VIEW|", "VIEW|COPY|"} {
				m := verifyInput("digest-patch", prefix+strings.ToUpper(algorithm+"|"+encoding), algorithm, encoding)
				data, _ := json.Marshal(m)
				body, prompt, err := reviewInput(data)
				if err != nil || prompt != contractInstruction || string(body) != string(data) {
					t.Fatal("rejected typed program", m, err)
				}
			}
		}
	}
}

func TestTypedContractRejectsUntrustedContext(t *testing.T) {
	g := fakeGateway(t, func(*http.Request) (*http.Response, error) { t.Fatal("unexpected dispatch"); return nil, nil })
	reject := func(input any) {
		t.Helper()
		if r, err := g.Review(t.Context(), 1, quote, "blocked", input); err == nil || r.Note != "" {
			t.Fatal("accepted invalid contract", input)
		}
	}
	for _, valid := range []map[string]string{tagInput(), verifyInput("go-raw-tag", ProposeRawTag, "hmac-sha256", "raw"), verifyInput("digest-patch", "VIEW|SHA256|HEX", "sha256", "hex")} {
		for k := range valid {
			m := maps.Clone(valid)
			delete(m, k)
			reject(m)
			m[k] = "arbitrary"
			reject(m)
		}
		m := maps.Clone(valid)
		m["path"] = "private"
		reject(m)
	}
	reject(verifyInput("digest-patch", "VIEW|SHA256|HEX", "sha384", "hex"))
	reject(verifyInput("digest-patch", "VIEW|SHA256|BASE64", "sha256", "hex"))
	reject(verifyInput("go-raw-tag", "VIEW|SHA256|HEX", "hmac-sha256", "raw"))
	reject(verifyInput("go-raw-tag", "DEFER", "hmac-sha256", "raw"))
	reject(json.RawMessage(`{"task":"bad","task":"go-raw-tag","algorithm":"hmac-sha256","encoding":"raw","input":"bytes"}`))
	reject(json.RawMessage(`{"task":"go-raw-tag","algorithm":"hmac-sha256","encoding":"raw","input":null}`))
	if pending, err := g.Ledger.Pending(1); err != nil || len(pending) > 0 {
		t.Fatal("malformed context incurred a charge")
	}
}

func TestTypedContractProviders(t *testing.T) {
	for _, profile := range []Profile{chatProfile(), messagesProfile(), {Name: "metered", URL: "https://example.invalid", MaxCharge: 50}} {
		t.Run(profile.Name, func(t *testing.T) {
			var data map[string]string
			var prompt, result string
			calls := 0
			g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
				calls++
				var wire struct {
					Request
					System   []struct{ Text string }
					Messages []chatMessage
				}
				if err := json.NewDecoder(req.Body).Decode(&wire); err != nil {
					t.Fatal(err)
				}
				raw, _ := json.Marshal(data)
				switch {
				case profile.Chat != nil:
					if len(wire.Messages) != 2 || wire.Messages[0].Content != prompt || wire.Messages[1].Content != string(raw) {
						t.Fatal("unexpected chat context")
					}
					return chatReply(strings.Replace(answer, " Check compatibility. ", result, 1))
				case profile.Messages != nil:
					if len(wire.System) != 1 || wire.System[0].Text != prompt || len(wire.Messages) != 1 || wire.Messages[0].Content != string(raw) {
						t.Fatal("unexpected messages context")
					}
					return chatReply(strings.Replace(message, "Check compatibility.", result, 1))
				default:
					if wire.Instruction != prompt || string(wire.Context) != string(raw) {
						t.Fatal("unexpected metered context")
					}
					return chatReply(fmt.Sprintf(`{"operation_id":%q,"model":"metered","total_charge_nanos":10,"note":%q}`, wire.Operation, result))
				}
			})
			g.Profile = profile
			for i, tc := range []struct {
				meta      map[string]string
				prompt    string
				decisions []string
			}{
				{tagInput(), rawTagInstruction, []string{ProposeRawTag, DeferContract}},
				{verifyInput("go-raw-tag", ProposeRawTag, "hmac-sha256", "raw"), contractInstruction, []string{ContractMatch, ContractMismatch, DeferContract}},
				{verifyInput("digest-patch", "VIEW|COPY|SHA512|BASE64URL", "sha512", "base64url"), contractInstruction, []string{ContractMatch, ContractMismatch, DeferContract}},
			} {
				data, prompt = tc.meta, tc.prompt
				for j, note := range tc.decisions {
					result = note
					before := calls
					op := fmt.Sprintf("typed-%d-%d", i, j)
					for range 2 {
						reply, err := g.Review(t.Context(), 1, 10*profile.MaxCharge, op, data)
						if err != nil || reply.Note != note || reply.Investigation || calls != before+1 {
							t.Fatal(reply, err, calls)
						}
					}
				}
			}
			// A generation operation cannot be replayed as the reviewer.
			if _, err := g.Review(t.Context(), 1, 10*profile.MaxCharge, "typed-0-0", data); !errors.Is(err, ErrConflict) {
				t.Fatal(err)
			}
		})
	}
}

func TestTypedContractRefusalFallbackAndStrictOutput(t *testing.T) {
	for _, profile := range []Profile{chatProfile(), messagesProfile()} {
		profile.FallbackHeader = "X-Test-Routed"
		t.Run(profile.Name, func(t *testing.T) {
			for _, tc := range []struct {
				scenario, answer string
				want             error
			}{
				{"fallback", ContractMatch, ErrRouted},
				{"refusal", ContractMatch, ErrRefused},
				{"wrong stage", ProposeRawTag, nil},
				{"whitespace", " " + ContractMatch, nil},
				{"suffix", "CONTRACT_MATCH extra", nil},
				{"generation", ContractMatch, nil},
				{"wrong tag", "RAW|HMAC-SHA512", nil},
				{"duplicate", ContractMatch, ErrPending},
			} {
				t.Run(tc.scenario, func(t *testing.T) {
					data := verifyInput("go-raw-tag", ProposeRawTag, "hmac-sha256", "raw")
					if tc.scenario == "generation" || tc.scenario == "wrong tag" {
						data = tagInput()
					}
					calls := 0
					g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
						calls++
						raw := strings.Replace(answer, " Check compatibility. ", tc.answer, 1)
						if profile.Messages != nil {
							raw = strings.Replace(message, "Check compatibility.", tc.answer, 1)
						}
						switch tc.scenario {
						case "refusal":
							if profile.Messages != nil {
								raw = strings.Replace(raw, `"end_turn"`, `"refusal"`, 1)
							} else {
								raw = strings.Replace(raw, `"stop"`, `"content_filter"`, 1)
							}
						case "duplicate":
							raw = strings.Replace(raw, `"model":`, `"Model":"other","model":`, 1)
						}
						res, err := chatReply(raw)
						if tc.scenario == "fallback" {
							res.Header.Set(profile.FallbackHeader, "true")
						}
						return res, err
					})
					g.Profile = profile
					for range 2 {
						reply, err := g.Review(t.Context(), 1, profile.MaxCharge, "verify", data)
						if err == nil || tc.want != nil && !errors.Is(err, tc.want) || reply.Note != "" || calls != 1 {
							t.Fatal(reply, err, calls)
						}
					}
					p, err := g.Ledger.Status(1, profile.MaxCharge, time.Now())
					if err != nil || p.Spent+p.Reserved == 0 {
						t.Fatal("missing accounting for unusable response")
					}
				})
			}
		})
	}
}

func TestTypedContractInvalidReplay(t *testing.T) {
	calls := 0
	g := fakeGateway(t, func(req *http.Request) (*http.Response, error) {
		calls++
		return chatReply(strings.Replace(answer, " Check compatibility. ", ContractMatch, 1))
	})
	m := verifyInput("go-raw-tag", ProposeRawTag, "hmac-sha256", "raw")
	if _, err := g.Review(t.Context(), 1, quote, "verify", m); err != nil {
		t.Fatal(err)
	}
	if err := g.Ledger.DB.Update(func(tx *bolt.Tx) error {
		var op Operation
		if err := get(tx, operations, key(1, "verify"), &op); err != nil {
			return err
		}
		op.Answer = strings.Replace(op.Answer, ContractMatch, ProposeRawTag, 1)
		return save(tx, operations, key(1, "verify"), op)
	}); err != nil {
		t.Fatal(err)
	}
	if reply, err := g.Review(t.Context(), 1, quote, "verify", m); err == nil || reply.Note != "" || calls != 1 {
		t.Fatal("corrupt cached result reused or recharged")
	}
}
