// Package runnerllm adapts the metered gateway to a network-isolated llama.cpp
// process. Only typed digest proposals and contract comparisons are supported.
package runnerllm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/model"
)

const (
	name        = "Qwen3-4B-Q4_K_M"
	maxOutput   = 48
	maxResponse = 16 << 10
)

var (
	errInvalid = errors.New("invalid runner inference request or completion")
	operation  = regexp.MustCompile("^[a-f0-9]{64}$")
)

// Profile uses a one-cent admission reservation. Successful local reviews
// settle at zero. The URL identifies the route and is never dialed.
func Profile() model.Profile {
	return model.Profile{Adapter: "metered", Name: name, URL: "https://127.0.0.1:18947/review/v2",
		MaxCharge: 10_000_000, TokenEnv: "CIPHERMEND_MODEL_KEY", FallbackHeader: "X-Model-Fallback"}
}

type runner struct{ local *http.Transport }

// Transport has no proxy, TCP fallback or redirects. The socket must belong to
// the isolated model in a private runner directory outside the checkout.
func Transport(socketPath string) http.RoundTripper {
	return &runner{local: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			if !filepath.IsAbs(socketPath) {
				return nil, errInvalid
			}
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
		DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: maxResponse,
	}}
}

func (t *runner) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body == nil {
		return nil, errInvalid
	}
	defer r.Body.Close()
	p := Profile()
	if r.Method != http.MethodPost || r.URL == nil || r.URL.String() != p.URL ||
		r.ContentLength < 1 || r.ContentLength > 4096 || len(r.TransferEncoding) != 0 ||
		len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" ||
		len(r.Header.Values("Authorization")) != 1 || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") ||
		len(r.Header.Get("Authorization")) <= len("Bearer ") || len(r.Header.Values("Idempotency-Key")) != 1 {
		return nil, errInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, r.ContentLength+1))
	var req model.Request
	if err != nil || int64(len(raw)) != r.ContentLength || json.Unmarshal(raw, &req) != nil ||
		req.Model != p.Name || req.Ceiling != p.MaxCharge || !operation.MatchString(req.Operation) ||
		req.Operation != r.Header.Get("Idempotency-Key") {
		return nil, errInvalid
	}
	// The gateway always emits canonical JSON. Reject extra or duplicate
	// fields at the envelope and context boundaries.
	canonical, err := json.Marshal(req)
	if err != nil || !bytes.Equal(raw, canonical) || !model.ValidReviewRequest(req) {
		return nil, errInvalid
	}
	payload, options, err := completion(req)
	if err != nil {
		return nil, errInvalid
	}
	ctx, cancel := context.WithTimeout(r.Context(), 53*time.Second)
	defer cancel()
	// Build a fresh request. The bearer token, operation ID and other
	// gateway headers are never forwarded to the inference process.
	local, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/v1/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return nil, errInvalid
	}
	local.Header.Set("Content-Type", "application/json")
	res, err := t.local.RoundTrip(local)
	if err != nil {
		return nil, errInvalid
	}
	defer res.Body.Close()
	result, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || res.StatusCode != http.StatusOK || len(result) > maxResponse ||
		len(res.Header.Values(p.FallbackHeader)) != 0 || len(res.Trailer.Values(p.FallbackHeader)) != 0 ||
		p.CheckCompletionRoute(res.Header, result) != nil {
		return nil, errInvalid
	}
	answer, err := decision(result, options)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(model.Response{Model: name, Operation: req.Operation, Charge: new(int64), Note: answer})
	if err != nil {
		return nil, errInvalid
	}
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Request: r,
		Header: http.Header{"Content-Type": {"application/json"}}, ContentLength: int64(len(body)),
		Body: io.NopCloser(bytes.NewReader(body))}, nil
}

// completion requires gateway-validated context. It never accepts source
// tasks, free-form prompts or a grammar supplied by the target repository.
func completion(req model.Request) ([]byte, []string, error) {
	var data map[string]string
	if json.Unmarshal(req.Context, &data) != nil {
		return nil, nil, errInvalid
	}
	alg, enc := strings.ToUpper(data["algorithm"]), strings.ToUpper(data["encoding"])
	var question string
	var options []string
	switch {
	case data["task"] == "digest-patch":
		question = string(req.Context)
		options = []string{"VIEW|" + alg + "|" + enc, "VIEW|COPY|" + alg + "|" + enc, model.DeferDigest}
	case data["task"] == "verify-contract" && data["kind"] == "digest-patch":
		fields := strings.Split(data["program"], "|")
		question = fmt.Sprintf("Compare these two records. Return CONTRACT_MATCH if both fields agree, "+
			"CONTRACT_MISMATCH if either field differs, or DEFER if uncertain.\n"+
			"Required: algorithm=%s, encoding=%s\nProposed: algorithm=%s, encoding=%s\nVerdict:",
			alg, enc, fields[len(fields)-2], fields[len(fields)-1])
		options = []string{model.ContractMatch, model.ContractMismatch, model.DeferContract}
	default:
		return nil, nil, errInvalid
	}
	var grammar []string
	for _, option := range options {
		grammar = append(grammar, strconv.Quote(option))
	}
	payload, err := json.Marshal(map[string]any{
		"model": name, "temperature": 0, "max_tokens": maxOutput, "n": 1, "stream": false,
		"cache_prompt": false, "seed": 42, "chat_template_kwargs": map[string]bool{"enable_thinking": false},
		"messages": []map[string]string{{"role": "system", "content": req.Instruction}, {"role": "user", "content": question}},
		"grammar":  "root ::= " + strings.Join(grammar, " | "),
	})
	return payload, options, err
}

func decision(result []byte, options []string) (string, error) {
	var reply struct {
		Error   json.RawMessage
		Choices []struct {
			Finish  string `json:"finish_reason"`
			Message struct {
				Role, Content, Refusal string
				Tools                  []json.RawMessage `json:"tool_calls"`
				Function               json.RawMessage   `json:"function_call"`
			}
		}
		Usage struct {
			Input  int `json:"prompt_tokens"`
			Output int `json:"completion_tokens"`
			Total  int `json:"total_tokens"`
		}
	}
	if json.Unmarshal(result, &reply) != nil || len(reply.Choices) != 1 || len(reply.Error) > 0 {
		return "", errInvalid
	}
	choice, usage := reply.Choices[0], reply.Usage
	msg := choice.Message
	if choice.Finish != "stop" || msg.Role != "assistant" || msg.Refusal != "" || len(msg.Tools) != 0 ||
		len(msg.Function) != 0 || !slices.Contains(options, msg.Content) ||
		usage.Input < 1 || usage.Input > 1024 || usage.Output < 1 || usage.Output > maxOutput ||
		usage.Total != usage.Input+usage.Output {
		return "", errInvalid
	}
	return msg.Content, nil
}
