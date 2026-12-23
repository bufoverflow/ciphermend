// Package model owns provider credentials, request idempotency and budget admission.
// Monetary amounts are integer nanodollars. No worker has a direct provider key.
package model

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/vault"
	bolt "go.etcd.io/bbolt"
)

var ErrDeferred = errors.New("deferred_budget")
var ErrPending = errors.New("provider_charge_unresolved")
var ErrConflict = errors.New("model_operation_conflict")
var periods = []byte("budget-v1")
var operations = []byte("model-operations-v1")
var suspended = []byte("model-suspended-v1")

type Period struct {
	Month     string `json:"month"`
	Limit     int64  `json:"limit_nanos"`
	Spent     int64  `json:"spent_nanos"`
	Reserved  int64  `json:"reserved_nanos"`
	Remaining int64  `json:"remaining_nanos"`
	Suspended bool   `json:"suspended"`
}
type Operation struct {
	ID, Month, RequestHash, State string
	Quote, Actual                 int64
	Version                       int64
	Created                       time.Time
	Purged                        bool             `json:",omitempty"`
	Answer                        string           `json:",omitempty"`
	Model                         string           `json:",omitempty"`
	Chat                          *ChatPricing     `json:",omitempty"`
	Messages                      *MessagesPricing `json:",omitempty"`
	Route                         route            `json:",omitzero"`
	Receipt                       *TokenReceipt    `json:",omitempty"`
}
type Ledger struct{ DB *bolt.DB }

func key(id int64, s string) []byte { return []byte(fmt.Sprintf("%d:%s", id, s)) }
func get(tx *bolt.Tx, b, k []byte, out any) error {
	bucket := tx.Bucket(b)
	if bucket == nil {
		return nil
	}
	if v := bucket.Get(k); v != nil {
		data, err := vault.Open(tx, b, k, v)
		if err != nil {
			return err
		}
		return json.Unmarshal(data, out)
	}
	return nil
}
func save(tx *bolt.Tx, b, k []byte, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	bucket, err := tx.CreateBucketIfNotExists(b)
	if err != nil {
		return err
	}
	data, err = vault.Seal(tx, b, k, data)
	if err != nil {
		return err
	}
	return bucket.Put(k, data)
}
func (l Ledger) Status(id, limit int64, t time.Time) (p Period, err error) {
	p.Month = t.UTC().Format("2006-01")
	err = l.DB.View(func(tx *bolt.Tx) error {
		if e := get(tx, periods, key(id, p.Month), &p); e != nil {
			return e
		}
		return get(tx, suspended, key(id, "all"), &p.Suspended)
	})
	p.Limit = limit
	p.Remaining = max(int64(0), limit-p.Spent-p.Reserved)
	return
}

// Begin commits a single-use dispatch lease before making the irreversible provider call.
// A crash from that point onward leaves the full reservation in place.
func (l Ledger) Begin(id, limit, quote int64, opID, hash string, t time.Time) (op Operation, send bool, err error) {
	return l.begin(id, limit, quote, opID, hash, t, Profile{})
}
func (l Ledger) begin(id, limit, quote int64, opID, hash string, t time.Time, profile Profile) (op Operation, send bool, err error) {
	if id <= 0 || limit < 0 || quote <= 0 || opID == "" || hash == "" {
		return op, false, errors.New("invalid reservation")
	}
	month := t.UTC().Format("2006-01")
	err = l.DB.Update(func(tx *bolt.Tx) error {
		if e := get(tx, operations, key(id, opID), &op); e != nil {
			return e
		}
		if op.ID != "" {
			if op.RequestHash != hash {
				return ErrConflict
			}
			if op.State != "settled" {
				return ErrPending
			}
			return nil
		}
		p := Period{Month: month}
		if e := get(tx, periods, key(id, month), &p); e != nil {
			return e
		}
		var stop bool
		if e := get(tx, suspended, key(id, "all"), &stop); e != nil {
			return e
		}
		if stop || p.Spent > limit || p.Reserved > limit-p.Spent || quote > limit-p.Spent-p.Reserved {
			return ErrDeferred
		}
		p.Limit = limit
		p.Reserved += quote
		op = Operation{ID: opID, Month: month, RequestHash: hash, State: "dispatching", Quote: quote, Created: t.UTC(), Model: profile.Name, Chat: profile.Chat, Messages: profile.Messages}
		if e := save(tx, periods, key(id, month), p); e != nil {
			return e
		}
		send = true
		return save(tx, operations, key(id, opID), op)
	})
	return op, send && err == nil, err
}
func (l Ledger) Settle(id int64, opID string, version, actual int64, answer string) error {
	return l.settle(id, opID, version, actual, answer, nil, route{})
}
func (l Ledger) settle(id int64, opID string, version, actual int64, answer string, receipt *TokenReceipt, r route) error {
	if version < 1 || actual < 0 {
		return errors.New("invalid usage receipt")
	}
	return l.DB.Update(func(tx *bolt.Tx) error {
		var op Operation
		if e := get(tx, operations, key(id, opID), &op); e != nil {
			return e
		}
		if op.ID == "" {
			return errors.New("operation missing")
		}
		if version < op.Version {
			return nil
		}
		if version == op.Version {
			if op.Actual != actual {
				return ErrConflict
			}
			return nil
		}
		var p Period
		if e := get(tx, periods, key(id, op.Month), &p); e != nil {
			return e
		}
		if op.Version == 0 {
			if p.Reserved < op.Quote {
				return errors.New("missing reservation")
			}
			p.Reserved -= op.Quote
			op.Answer = answer
			op.Receipt = receipt
			if r.Outcome != "" || r.Model != "" {
				op.Route = r
			}
		}
		if p.Spent < op.Actual || actual > math.MaxInt64-(p.Spent-op.Actual)-p.Reserved {
			return errors.New("usage amount outside ledger range")
		}
		p.Spent = p.Spent - op.Actual + actual
		op.Version = version
		op.Actual = actual
		op.State = "settled"
		if actual > op.Quote || p.Spent+p.Reserved > p.Limit || exceeded(op.Chat, op.Messages, receipt) {
			if e := save(tx, suspended, key(id, "all"), true); e != nil {
				return e
			}
		}
		// A response can race an uninstall. Settle its cost without
		// reintroducing provider content into a revoked grant.
		if op.Purged {
			op.purge()
		}
		if e := save(tx, periods, key(id, op.Month), p); e != nil {
			return e
		}
		return save(tx, operations, key(id, opID), op)
	})
}
func exceeded(chat *ChatPricing, messages *MessagesPricing, receipt *TokenReceipt) bool {
	return chat.exceeded(receipt) || messages != nil && messages.exceeded(receipt)
}

// Record only a structured reason for withholding output when the tariff or
// receipt is uncertain. Keep the full reservation outstanding.
func (l Ledger) hold(id int64, opID string, r route) error {
	return l.DB.Update(func(tx *bolt.Tx) error {
		var op Operation
		if err := get(tx, operations, key(id, opID), &op); err != nil {
			return err
		}
		if op.ID != opID || op.State != "dispatching" || op.Purged {
			return ErrConflict
		}
		op.Route = r
		return save(tx, operations, key(id, opID), op)
	})
}

func (l Ledger) Pending(id int64) (out []Operation, err error) {
	err = l.DB.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(operations)
		if b == nil {
			return nil
		}
		prefix := key(id, "")
		cur := b.Cursor()
		for k, v := cur.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, v = cur.Next() {
			var op Operation
			data, err := vault.Open(tx, operations, k, v)
			if err != nil {
				return err
			}
			if e := json.Unmarshal(data, &op); e != nil {
				return e
			}
			if op.State != "settled" {
				out = append(out, op)
			}
		}
		return nil
	})
	return
}

// Profile defaults to a trusted metered endpoint. Token-priced adapters
// require explicit, enforceable bounds on every billable token.
type Profile struct {
	Adapter        string           `json:"adapter,omitempty"`
	URL            string           `json:"url"`
	Name           string           `json:"model"`
	TokenEnv       string           `json:"token_env"`
	MaxCharge      int64            `json:"max_charge_nanos"`
	Chat           *ChatPricing     `json:"chat,omitempty"`
	Messages       *MessagesPricing `json:"messages,omitempty"`
	FallbackHeader string           `json:"fallback_header,omitempty"`
}
type Gateway struct {
	Ledger  Ledger
	Profile Profile
	Token   string
	Client  *http.Client
	// Disposable runners must persist the reservation outside the job
	// before transmitting a request. Replays never invoke this hook.
	BeforeSend func(context.Context) error
}
type Request struct {
	Operation   string          `json:"operation_id"`
	Model       string          `json:"model"`
	Ceiling     int64           `json:"maximum_charge_nanos"`
	Instruction string          `json:"instruction"`
	Context     json.RawMessage `json:"context"`
}
type Response struct {
	Operation     string `json:"operation_id"`
	Charge        *int64 `json:"total_charge_nanos"`
	Note          string `json:"note"`
	Investigation bool   `json:"investigation"`
	Model         string `json:"model,omitempty"`
}

func (p Profile) request(opID string, data []byte, prompt string) (payload []byte, quote int64, err error) {
	// Profile.Validate already checked both token quotes against MaxCharge.
	switch {
	case p.Chat != nil:
		payload, err = p.chatRequest(data, prompt)
		quote, _ = p.Chat.charge(p.Chat.MaxPrompt, p.Chat.MaxCompletion)
	case p.Messages != nil:
		payload, err = p.messagesRequest(data, prompt)
		quote, _ = p.Messages.quote()
	default:
		quote = p.MaxCharge
		payload, err = json.Marshal(Request{opID, p.Name, p.MaxCharge, prompt, data})
	}
	return payload, quote, err
}

func (g Gateway) Review(ctx context.Context, id, limit int64, opID string, metadata any) (Response, error) {
	var reply Response
	p := g.Profile
	if p.Chat != nil {
		prices := *p.Chat
		p.Chat = &prices
	}
	if p.Messages != nil {
		prices := *p.Messages
		p.Messages = &prices
	}
	if p.Validate() != nil || g.Token == "" || !operationID.MatchString(opID) {
		return reply, errors.New("unconfigured model profile")
	}
	data, err := json.Marshal(metadata)
	if err != nil || len(data) > 65536 {
		return reply, errors.New("invalid or oversized metadata")
	}
	data, prompt, err := reviewInput(data)
	if err != nil {
		return reply, err
	}
	// Source-derived identifiers and expressions must never reach a hosted
	// provider. Enforce the route before constructing a request or charging.
	if isSourceInstruction(prompt) && !p.localMeter() {
		return reply, errProfile
	}
	payload, quote, err := p.request(opID, data, prompt)
	if err != nil {
		return reply, err
	}
	if err := ctx.Err(); err != nil {
		return reply, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL, bytes.NewReader(payload))
	if err != nil {
		return reply, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.Token)
	req.Header.Set("Idempotency-Key", opID)
	if p.Messages != nil {
		req.Header.Set("anthropic-version", "2026-10-21")
		if p.Messages.WorkspaceID != "" {
			req.Header.Set("anthropic-workspace-id", p.Messages.WorkspaceID)
		}
	}
	// Bind replay to the destination, request and the complete tariff. Neither
	// the API key nor any model output participates in the reservation.
	binding, _ := json.Marshal([]any{p, json.RawMessage(payload)})
	hash := fmt.Sprintf("%x", sha256.Sum256(binding))
	op, send, err := g.Ledger.begin(id, limit, quote, opID, hash, time.Now(), p)
	if errors.Is(err, ErrPending) && op.Route.err() != nil {
		return Response{Model: op.Route.Model}, errors.Join(op.Route.err(), ErrPending)
	}
	if err != nil {
		return reply, err
	}
	if !send {
		if op.Route.err() != nil {
			return Response{Model: op.Route.Model, Operation: opID, Charge: &op.Actual}, op.Route.err()
		}
		if op.Answer == "" || op.Actual > op.Quote || exceeded(op.Chat, op.Messages, op.Receipt) {
			return reply, errors.New("settled operation without answer")
		}
		stored := []byte(op.Answer)
		if !unambiguous(stored) || json.Unmarshal(stored, &reply) != nil ||
			reply.Operation != opID || reply.Model != p.Name || !reply.validDecision(prompt, data, stored) {
			return Response{}, errors.New("invalid stored model decision")
		}
		reply.Charge = &op.Actual
		return reply, nil
	}
	client := http.Client{Timeout: 60 * time.Second}
	if g.Client != nil {
		client = *g.Client
	}
	if client.Timeout <= 0 || client.Timeout > time.Minute {
		client.Timeout = time.Minute
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	// A non-replayable body prevents automatic replay on a broken pooled connection.
	req.GetBody = nil
	if g.BeforeSend != nil && g.BeforeSend(ctx) != nil {
		return reply, ErrPending
	}
	res, err := client.Do(req)
	if err != nil {
		return reply, ErrPending
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
	if err != nil || res.StatusCode != 200 || len(raw) > 16384 {
		return Response{}, ErrPending
	}
	return g.Ledger.finish(id, opID, p, prompt, quote, res.Header, data, raw)
}

func (l Ledger) finish(id int64, opID string, p Profile, prompt string, quote int64, headers http.Header, data, raw []byte) (Response, error) {
	var reply Response
	var err error
	if !unambiguous(raw) {
		return Response{}, ErrPending
	}
	r := p.inspectRoute(headers, raw)
	if isSourceInstruction(prompt) && fallbackNotice(headers.Values("X-Model-Fallback")) {
		r.Outcome = "routed"
	}
	var receipt *TokenReceipt
	switch {
	case r.Outcome == "routed" && (p.Chat != nil || p.Messages != nil):
		// The configured token prices cannot be applied to a different model.
		err = ErrPending
	case p.Chat != nil:
		reply, receipt, err = p.chatResponse(opID, raw)
	case p.Messages != nil:
		reply, receipt, err = p.messagesResponse(opID, raw)
	default:
		if json.Unmarshal(raw, &reply) != nil || reply.Operation != opID || reply.Charge == nil || *reply.Charge < 0 {
			err = ErrPending
		}
	}
	if err != nil {
		if r.err() != nil {
			if holdErr := l.hold(id, opID, r); holdErr != nil {
				return Response{}, holdErr
			}
			return Response{Model: r.Model}, errors.Join(r.err(), ErrPending)
		}
		return Response{}, err
	}
	reply.Model = r.Model
	if prompt == instruction {
		reply.Note = strings.TrimSpace(reply.Note)
	}
	var normalized []byte
	// An unusable generation may still be billable. Persist only the receipt
	// and structured decision when a refusal or unexpected route occurs.
	breach := *reply.Charge > quote || exceeded(p.Chat, p.Messages, receipt)
	if !breach && r.err() == nil && reply.validDecision(prompt, data, raw) {
		normalized, _ = json.Marshal(reply)
	}
	if err = l.settle(id, opID, 1, *reply.Charge, string(normalized), receipt, r); err != nil {
		return Response{}, err
	}
	if breach {
		return Response{}, errors.New("model provider exceeded contracted bound")
	}
	if r.err() != nil {
		return Response{Operation: opID, Charge: reply.Charge, Model: r.Model}, r.err()
	}
	if normalized == nil {
		return Response{}, errors.New("no usable model text")
	}
	return reply, nil
}
