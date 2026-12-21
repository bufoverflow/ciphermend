package controller

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/vault"
	"github.com/bufoverflow/ciphermend/internal/worker"
	bolt "go.etcd.io/bbolt"
)

func recordAudit(tx *bolt.Tx, st State, now time.Time) error {
	return appendAudit(tx, st, auditSummary(st, now))
}

func TestReviewAuditRedactionAndAuthorization(t *testing.T) {
	s, _, st := setupReview(t)
	const secret = "CANARY-private-path/finding-id"
	valid := &worker.Result{Passed: true, SourceSHA: st.SHA, Summary: secret}
	st.Status = secret
	st.Records = map[string]Record{
		secret:     {State: "ready-for-review", Validation: valid, FindingID: secret, Reason: secret, Notes: secret},
		"draft":    {State: "investigation-draft"},
		"deferred": {State: "cooldown"},
		"ignored":  {State: "suppressed"},
		"failed":   {State: "blocked", Validation: &worker.Result{SourceSHA: st.SHA}},
		"unknown":  {State: secret, Validation: valid},
	}
	before := auditSummary(st, time.Now())
	for i, r := range []Record{
		{Private: true}, {PrivateOnly: true}, {Upstream: secret}, {AdvisoryID: secret},
	} {
		r.State = "ready-for-review"
		r.Validation = valid
		st.Records[string(rune('a'+i))] = r
	}
	if auditSummary(st, before.At) != before {
		t.Fatal("private work changed audit counters")
	}
	if err := s.finish(st, nil); err != nil {
		t.Fatal(err)
	}
	saved, err := s.load(st.ID)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.audit(st.ID)
	want := AuditEntry{At: saved.LastReview, Ready: 1, Drafts: 1, Validated: 1, Held: 2, Failed: 1, Suppressed: 1}
	if err != nil || len(rows) != 1 || rows[0] != want {
		t.Fatal("audit did not persist public disposition counts", rows, err)
	}
	call := func(repo, token string, want int) []byte {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/repositories/"+repo+"/audit", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != want || strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), token) {
			t.Fatal("bad response or leaked data", w.Code)
		}
		return w.Body.Bytes()
	}
	var public []AuditEntry
	if err := json.Unmarshal(call("1", repoToken, http.StatusOK), &public); err != nil || len(public) != 1 || public[0] != want {
		t.Fatal("unexpected repository audit response", err)
	}
	call("3", repoToken, http.StatusForbidden)
	other, err := s.audit(3)
	if err != nil || len(other) != 0 {
		t.Fatal("cross-repository audit data", err)
	}
	g := s.Grants[1]
	g.Installation++
	s.Grants[1] = g
	call("1", repoToken, http.StatusForbidden)
	g.Installation--
	g.MirrorFor = 3
	s.Grants[1] = g
	call("1", repoToken, http.StatusForbidden)
	if err := s.finish(saved, nil); err != nil {
		t.Fatal(err)
	}
	g.MirrorFor = 0
	s.Grants[1] = g
	if rows, err := s.audit(1); err != nil || len(rows) != 1 {
		t.Fatal("mirror review counted", err)
	}
	if err := s.update(1, func(st *State) error { st.Disabled = true; return nil }); err != nil {
		t.Fatal(err)
	}
	call("1", repoToken, http.StatusForbidden)
	if _, err := s.audit(1); !errors.Is(err, errRevoked) {
		t.Fatal("disabled grant can read review history", err)
	}
}

func TestAuditRetentionAndPurge(t *testing.T) {
	s, _, st := setupReview(t)
	now := time.Now().UTC().Truncate(time.Second)
	err := s.DB.Update(func(tx *bolt.Tx) error {
		if err := recordAudit(tx, st, now.Add(-auditLifetime)); err != nil {
			return err
		}
		// A read with no intervening writes cannot expose expired history.
		expired, err := auditEntries(tx, st.ID, now)
		if err != nil || len(expired) != 0 {
			t.Fatal("entry survived retention boundary", err)
		}
		for i := auditCapacity + 1; i >= 0; i-- {
			if err := recordAudit(tx, st, now.Add(-time.Duration(i)*time.Minute)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.audit(st.ID)
	if err != nil || len(rows) != auditCapacity || !rows[0].At.Equal(now.Add(-(auditCapacity-1)*time.Minute)) || !rows[len(rows)-1].At.Equal(now) {
		t.Fatal("history is not bounded and ordered", err)
	}
	if err := s.DB.Update(func(tx *bolt.Tx) error { return clearAudit(tx, st.ID) }); err != nil {
		t.Fatal(err)
	}
	if rows, err := s.audit(st.ID); err != nil || len(rows) != 0 {
		t.Fatal("history retained after purge", err)
	}
}

func TestAuditEncryptedStorageAndIntegrity(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "encrypted.db"), 0600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := vault.Configure(db, base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))); err != nil {
		t.Fatal(err)
	}
	defer vault.Forget(db)
	st := State{ID: 8}
	now := time.Now().UTC()
	err = db.Update(func(tx *bolt.Tx) error {
		if err := recordAudit(tx, st, now); err != nil {
			return err
		}
		b := tx.Bucket(auditBucket)
		data := bytes.Clone(b.Get(idKey(st.ID)))
		if len(data) == 0 || json.Valid(data) || bytes.Contains(data, []byte("validated")) {
			t.Fatal("plaintext audit entry")
		}
		rows, err := auditEntries(tx, st.ID, now)
		if err != nil || len(rows) != 1 || !rows[0].At.Equal(now) {
			t.Fatal("could not read sealed history", err)
		}
		if err := b.Put(idKey(9), data); err != nil {
			return err
		}
		if _, err := auditEntries(tx, 9, now); err == nil {
			t.Fatal("ciphertext valid under different repository")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error { return recordAudit(tx, State{ID: 9}, now) })
	if err == nil {
		t.Fatal("overwrote invalid audit history")
	}
}
