package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/vault"
)

func TestEncryptedOfflineBackup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.db")
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{37}, 32))
	t.Setenv("CIPHERMEND_STATE_KEY", key)
	db, err := openDB(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger := model.Ledger{DB: db}
	const canary = "sensitive-review-canary"
	if _, ok, e := ledger.Begin(1, 300, 100, "work", "input", time.Now()); !ok || e != nil {
		t.Fatal(e)
	}
	if err := ledger.Settle(1, "work", 1, 5, canary); err != nil {
		t.Fatal(err)
	}
	vault.Forget(db)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || bytes.Contains(b, []byte(canary)) {
		t.Fatal("readable or unavailable model cache")
	}
	check := func() error {
		var out bytes.Buffer
		err := execute(t.Context(), []string{"verify-backup", "-db", path}, &out)
		if bytes.Contains(out.Bytes(), []byte(canary)) {
			t.Fatal("exposed material")
		}
		return err
	}
	if err := check(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "abc", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{18}, 32))} {
		t.Setenv("CIPHERMEND_STATE_KEY", bad)
		if check() == nil {
			t.Fatal("incorrect key accepted")
		}
	}
	t.Setenv("CIPHERMEND_STATE_KEY", key)
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, b) {
		t.Fatal("verification modified backup")
	}
}
