package model

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/vault"
	bolt "go.etcd.io/bbolt"
)

func TestPurgeResponsesRetainsAccountingAndIsolation(t *testing.T) {
	l := ledger(t)
	if err := vault.Configure(l.DB, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, 32))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vault.Forget(l.DB) })
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	for _, id := range []int64{1, 10} {
		for i := 0; i < 40; i++ {
			op := fmt.Sprintf("review-%d", i)
			_, send, err := l.begin(id, 1000, 10, op, "hash", now, Profile{Name: "reviewer"})
			if !send || err != nil {
				t.Fatal(send, err)
			}
			if err := l.Settle(id, op, 1, 5, "canary"); err != nil {
				t.Fatal(err)
			}
		}
		if _, send, err := l.Begin(id, 1000, 20, "in-flight", "hash", now); !send || err != nil {
			t.Fatal(send, err)
		}
	}
	for range 2 {
		if err := l.DB.Update(func(tx *bolt.Tx) error { return PurgeResponses(tx, 1) }); err != nil {
			t.Fatal(err)
		}
	}
	checkUsage := func(wantSpent, wantReserved int64) {
		t.Helper()
		if err := l.DB.View(func(tx *bolt.Tx) error {
			got, held, err := UsageIn(tx, 1, now.In(time.FixedZone("east", 3600)))
			if err != nil || got != wantSpent || held != wantReserved {
				t.Errorf("usage %d, %d, %v", got, held, err)
			}
			got, held, err = UsageIn(tx, 1, now.Add(time.Hour))
			if err != nil || got != 0 || held != 0 {
				t.Errorf("next month %d, %d, %v", got, held, err)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	checkUsage(200, 20)
	for _, id := range []int64{1, 10} {
		for i := 0; i < 40; i++ {
			op, send, err := l.Begin(id, 1000, 10, fmt.Sprintf("review-%d", i), "hash", now)
			if send || err != nil || op.Actual != 5 || op.Purged != (id == 1) {
				t.Fatal("duplicate or missing charge", err)
			}
			if id == 1 && (op.Answer != "" || op.Model != "") || id == 10 && (op.Answer != "canary" || op.Model != "reviewer") {
				t.Fatal("incorrect purge scope")
			}
		}
	}
	if pending, e := l.Pending(1); e != nil || len(pending) != 1 || !pending[0].Purged {
		t.Fatal("lost pending reservation", e)
	}
	if _, send, e := l.Begin(1, 1000, 20, "in-flight", "hash", now); send || !errors.Is(e, ErrPending) {
		t.Fatal("resent during revocation", e)
	}
	if e := l.Settle(1, "in-flight", 1, 9, "late-canary"); e != nil {
		t.Fatal(e)
	}
	if e := l.Settle(1, "in-flight", 2, 8, "another-canary"); e != nil {
		t.Fatal(e)
	}
	if op, send, e := l.Begin(1, 1000, 20, "in-flight", "hash", now); e != nil || send || op.Answer != "" || !op.Purged || op.Actual != 8 {
		t.Fatal("late settlement restored content", e)
	}
	checkUsage(208, 0)
}
