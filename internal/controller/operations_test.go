package controller

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/vault"
	bolt "go.etcd.io/bbolt"
)

func TestEncryptedReviewRestartPauseRevocationAndReinstall(t *testing.T) {
	s, remote, _ := setupReview(t)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	t.Setenv("CIPHERMEND_STATE_KEY", key)
	path := filepath.Join(t.TempDir(), "state.db")
	start := func() {
		t.Helper()
		db, e := bolt.Open(path, 0600, nil)
		if e != nil {
			t.Fatal(e)
		}
		if e := vault.Configure(db, key); e != nil {
			db.Close()
			t.Fatal(e)
		}
		s.DB = db
		if err := s.Init(nil); err != nil {
			t.Fatal(err)
		}
	}
	stop := func() {
		vault.Forget(s.DB)
		if err := s.DB.Close(); err != nil {
			t.Fatal(err)
		}
	}
	start()
	persistReleaseReview(t, s, s.Grants[1])
	initial, err := s.load(1)
	if err != nil || initial.SHA != remote.snapshot || len(initial.Records) == 0 {
		t.Fatal("missing persisted review", err)
	}
	const delivery = "manual:1:private-idempotency-canary"
	calls := 0
	apply := func(*bolt.Tx) error { calls++; return nil }
	if err := s.event(delivery, "sensitive-digest", apply); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ledger := model.Ledger{DB: s.DB}
	if _, send, e := ledger.Begin(1, 50, 20, "paid", "hash", now); e != nil || !send {
		t.Fatal("reservation", e)
	}
	if err := ledger.Settle(1, "paid", 1, 11, "sensitive-provider-answer"); err != nil {
		t.Fatal(err)
	}
	stop()
	data, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	for _, sensitive := range []string{"example/interop", delivery, "sensitive-digest", "sensitive-provider-answer", repoToken, "next_review"} {
		if bytes.Contains(data, []byte(sensitive)) {
			t.Fatal("plaintext in encrypted database")
		}
	}
	s.C.Paused = true
	start()
	defer stop()
	if err := s.event(delivery, "sensitive-digest", apply); err != nil || calls != 1 {
		t.Fatal("lost replay protection", err)
	}
	if err := s.event(delivery, "other", apply); !errors.Is(err, conflict) || calls != 1 {
		t.Fatal("missed delivery conflict", err)
	}
	cur, e := s.load(1)
	if e != nil || cur.SHA != initial.SHA || cur.Fence <= initial.Fence || s.live(&cur) {
		t.Fatal("restart did not fence work", e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.Start(ctx)
	if e := s.finish(initial, nil); !errors.Is(e, errRevoked) {
		t.Fatal("accepted obsolete completion", e)
	}
	if rows, e := s.audit(1); e != nil || len(rows) != 1 || !rows[0].At.Equal(initial.LastReview) {
		t.Fatal("lost audit", e)
	}
	hook := func(kind, delivery, body string) {
		t.Helper()
		req := httptest.NewRequest("POST", "/v1/github/webhooks", bytes.NewBufferString(body))
		mac := hmac.New(sha256.New, s.Secret)
		mac.Write([]byte(body))
		req.Header.Set("X-Hub-Signature-256", fmt.Sprintf("sha256=%x", mac.Sum(nil)))
		req.Header.Set("X-GitHub-Event", kind)
		req.Header.Set("X-GitHub-Delivery", delivery)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != 202 || kind == "issue_comment" && !bytes.Contains(w.Body.Bytes(), []byte(`"accepted":false`)) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	hook("issue_comment", "paused-comment", `{}`)
	hook("installation_repositories", "remove", `{"installation":{"id":2},"repositories_removed":[{"id":1}]}`)
	if st, e := s.load(1); e != nil || !st.Disabled || len(st.Records) != 0 || st.SHA != "" {
		t.Fatal("revocation failed during pause", e)
	}
	if _, e := s.audit(1); !errors.Is(e, errRevoked) {
		t.Fatal("audit available after removal", e)
	}
	hook("installation_repositories", "reinstall", `{"installation":{"id":2},"repositories_added":[{"id":1,"full_name":"example/interop"}]}`)
	if rows, e := s.audit(1); e != nil || len(rows) != 0 {
		t.Fatal("prior history inherited", e)
	}
	ledger.DB = s.DB
	if op, send, e := ledger.Begin(1, 50, 20, "paid", "hash", now); e != nil || send || !op.Purged || op.Answer != "" || op.Actual != 11 {
		t.Fatal("invalid reinstall receipt", e)
	}
	if st, e := s.load(3); e != nil || st.Disabled {
		t.Fatal("unrelated repository disabled", e)
	}
	if p, e := ledger.Status(1, 50, now); e != nil || p.Remaining != 39 {
		t.Fatal("budget reset on reinstall", e)
	}
}

func TestRejectSharedStateSecrets(t *testing.T) {
	s, _, _ := setupReview(t)
	for _, credential := range []string{repoToken, string(s.Secret)} {
		t.Setenv("CIPHERMEND_STATE_KEY", credential)
		if err := s.Init(nil); err == nil {
			t.Fatal("shared state secret accepted")
		}
	}
}

func TestCrossInstallationLedgerReassignment(t *testing.T) {
	s, _, _ := setupReview(t)
	l := model.Ledger{DB: s.DB}
	if _, send, e := l.Begin(1, 100, 5, "pending", "prior-owner", time.Now()); e != nil || !send {
		t.Fatal(e)
	}
	c := s.C
	c.Grants = append([]Grant(nil), s.C.Grants...)
	c.Grants[0].Installation++
	next := &Service{DB: s.DB, Remote: s.Remote, Secret: s.Secret, C: c}
	if err := next.Init(nil); err == nil {
		t.Fatal("new tenant could inherit previous owner's ledger")
	}
	st, err := s.load(1)
	if err != nil || st.Installation != 2 {
		t.Fatal("changed enrollment despite failed transfer", err)
	}
}
