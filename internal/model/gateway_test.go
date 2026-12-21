package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	bolt "go.etcd.io/bbolt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func ledger(t *testing.T) Ledger {
	t.Helper()
	db, e := bolt.Open(t.TempDir()+"/ledger.db", 0600, nil)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { db.Close() })
	return Ledger{db}
}
func TestAtomicBudgetAndCorrections(t *testing.T) {
	l := ledger(t)
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, e := l.Begin(1, 100, 13, fmt.Sprint(i), "h", now)
			if e != nil && !errors.Is(e, ErrDeferred) {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	p, _ := l.Status(1, 100, now)
	ops, _ := l.Pending(1)
	if p.Reserved != 91 || len(ops) != 7 {
		t.Fatal(p, len(ops))
	}
	first := ops[0].ID
	if _, _, e := l.Begin(1, 100, 13, first, "h", now); e != ErrPending {
		t.Fatal(e)
	}
	for _, v := range [][2]int64{{1, 8}, {1, 8}, {2, 11}, {1, 8}, {3, 6}} {
		if e := l.Settle(1, first, v[0], v[1], ""); e != nil {
			t.Fatal(e)
		}
	}
	p, _ = l.Status(1, 100, now)
	if p.Spent != 6 || p.Reserved != 78 {
		t.Fatal(p)
	}
	next, _ := l.Status(1, 100, now.Add(time.Hour))
	if next.Remaining != 100 {
		t.Fatal(next)
	}
	if e := l.Settle(1, first, 4, 20, ""); e != nil {
		t.Fatal(e)
	}
	if _, _, e := l.Begin(1, 100, 1, "late", "h", now.Add(time.Hour)); e != ErrDeferred {
		t.Fatal(e)
	}
}
func TestGatewayDedup(t *testing.T) {
	n := 0
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		var req Request
		json.NewDecoder(r.Body).Decode(&req)
		if req.Ceiling != 30 || r.Header.Get("Authorization") != "Bearer example" {
			t.Error("bad request")
		}
		charge := int64(13)
		json.NewEncoder(w).Encode(Response{Operation: req.Operation, Charge: &charge, Note: "verified case", Model: req.Model})
	}))
	defer s.Close()
	g := Gateway{Ledger: ledger(t), Profile: Profile{URL: s.URL, Name: "adapter", MaxCharge: 30}, Token: "example", Client: s.Client()}
	for range 2 {
		r, e := g.Review(context.Background(), 1, 50, "k", metadata())
		if e != nil || r.Note != "verified case" {
			t.Fatal(r, e)
		}
	}
	if n != 1 {
		t.Fatalf("dispatched %d times", n)
	}
	m := metadata()
	m["advisory"] = "GO-2025-9999"
	if _, e := g.Review(context.Background(), 1, 50, "k", m); e != ErrConflict {
		t.Fatal(e)
	}
}
