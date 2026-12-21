package vault

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	bucket = []byte("repos-v1")
	row    = []byte("123")
	value  = []byte("private-review-3c238852661a")
	root   = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x37}, 32))
	other  = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x62}, 32))
)

func database(t *testing.T, path string, readOnly bool) *bolt.DB {
	t.Helper()
	if path == "" {
		path = filepath.Join(t.TempDir(), "controller.db")
	}
	db, err := bolt.Open(path, 0600, &bolt.Options{ReadOnly: readOnly, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Forget(db); db.Close() })
	return db
}

func configure(t *testing.T, db *bolt.DB, key string) {
	t.Helper()
	if err := Configure(db, key); err != nil {
		t.Fatal(err)
	}
}

func writeRecord(t *testing.T, db *bolt.DB) []byte {
	t.Helper()
	var out []byte
	if err := db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucket)
		if err != nil {
			return err
		}
		out, err = Seal(tx, bucket, row, value)
		if err != nil {
			return err
		}
		return b.Put(row, out)
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func readRecord(db *bolt.DB, raw []byte) error {
	return db.View(func(tx *bolt.Tx) error {
		if raw == nil {
			raw = tx.Bucket(bucket).Get(row)
		}
		got, err := Open(tx, bucket, row, raw)
		if err != nil {
			return err
		}
		if !bytes.Equal(got, value) {
			return errors.New("wrong content")
		}
		return nil
	})
}

func TestEncryptedRestartAndReadOnlyBackup(t *testing.T) {
	db := database(t, "", false)
	configure(t, db, root)
	first, second := writeRecord(t, db), writeRecord(t, db)
	if bytes.Equal(first, second) || bytes.Contains(second, value) {
		t.Fatal("missing randomized encryption")
	}
	path := db.Path()
	Forget(db)
	if !errors.Is(readRecord(db, nil), errState) {
		t.Fatal("unconfigured plaintext fallback")
	}
	if err := db.Update(func(tx *bolt.Tx) error { _, err := Seal(tx, bucket, row, value); return err }); !errors.Is(err, errState) {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || bytes.Contains(data, value) || bytes.Contains(data, []byte(root)) || bytes.Contains(data, bytes.Repeat([]byte{0x37}, 32)) {
		t.Fatal("readable sensitive data", err)
	}
	for _, ro := range []bool{true, false} {
		db = database(t, path, ro)
		for _, bad := range []string{"", other, "invalid"} {
			if err := Configure(db, bad); err == nil || (bad != "" && strings.Contains(err.Error(), bad)) {
				t.Fatal("invalid or disclosed key")
			}
		}
		configure(t, db, root)
		if err := readRecord(db, nil); err != nil {
			t.Fatal(err)
		}
		if Configure(db, "") == nil {
			t.Fatal("downgrade allowed")
		}
		Forget(db)
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, data) {
			t.Fatal("startup modified backup", err)
		}
	}
}

func TestPlaintextRequiresFreshDatabaseForOptIn(t *testing.T) {
	db := database(t, "", false)
	if !bytes.Equal(writeRecord(t, db), value) {
		t.Fatal("unconfigured mode")
	}
	configure(t, db, "")
	if err := readRecord(db, nil); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(Configure(db, root), errLegacy) {
		t.Fatal("in-place opt-in")
	}
	path := db.Path()
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	backup := database(t, path, true)
	configure(t, backup, "")
	if err := readRecord(backup, nil); err != nil {
		t.Fatal(err)
	}
	if err := backup.Close(); err != nil {
		t.Fatal(err)
	}
	db = database(t, path, false)
	if err := db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(bucket) }); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(Configure(db, root), errLegacy) {
		t.Fatal("ignored potential free-page plaintext")
	}
}

func TestKeyFormatAndLocationBinding(t *testing.T) {
	db := database(t, "", false)
	for _, bad := range []string{root + "\n", root[:len(root)-1], strings.Repeat("!", 44), base64.StdEncoding.EncodeToString(make([]byte, 31)), base64.StdEncoding.EncodeToString(make([]byte, 33))} {
		if err := Configure(db, bad); err == nil || strings.Contains(err.Error(), bad) {
			t.Fatal("invalid key accepted or logged")
		}
	}
	configure(t, db, root)
	data := writeRecord(t, db)
	if err := db.View(func(tx *bolt.Tx) error {
		reject := func(b, k, v []byte) {
			t.Helper()
			if result, err := Open(tx, b, k, v); err == nil || result != nil {
				t.Fatal("unverified bytes returned")
			}
		}
		reject(bucket, []byte("124"), data)
		reject([]byte("events-v1"), row, data)
		reject([]byte("repos-v11"), []byte("23"), data)
		reject(MarkerBucket(), row, data)
		reject(nil, row, data)
		reject(bucket, nil, data)
		reject(bucket, row, value)
		reject(bucket, row, nil)
		for i := range data {
			bad := bytes.Clone(data)
			bad[i] ^= 1
			reject(bucket, row, bad)
			reject(bucket, row, data[:i])
		}
		if _, err := Seal(tx, bucket, row, value); err == nil {
			t.Fatal("sealed without accounting")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	second := database(t, "", false)
	configure(t, second, root)
	secondData := writeRecord(t, second)
	if !errors.Is(readRecord(second, data), errState) || !errors.Is(readRecord(db, secondData), errState) {
		t.Fatal("ciphertext crossed database boundary")
	}
	Forget(second)
	if err := readRecord(db, nil); err != nil {
		t.Fatal("shared key lifecycle", err)
	}
}

func TestConfigureRejectsDamagedAndMixedRecords(t *testing.T) {
	for _, action := range []string{"mixed", "ciphertext", "key", "marker", "extra", "nested", "moved"} {
		t.Run(action, func(t *testing.T) {
			db := database(t, "", false)
			configure(t, db, root)
			raw := writeRecord(t, db)
			if err := db.Update(func(tx *bolt.Tx) error {
				b, m := tx.Bucket(bucket), tx.Bucket(MarkerBucket())
				switch action {
				case "mixed":
					return b.Put([]byte("456"), value)
				case "ciphertext":
					raw[len(raw)-1] ^= 1
					return b.Put(row, raw)
				case "key":
					k := []byte(keySlot)
					bad := bytes.Clone(m.Get(k))
					bad[0] ^= 1
					return m.Put(k, bad)
				case "marker":
					return tx.DeleteBucket(MarkerBucket())
				case "extra":
					return m.Put([]byte("extra"), value)
				case "nested":
					_, err := b.CreateBucket([]byte("nested"))
					return err
				default:
					return b.Put([]byte("456"), raw)
				}
			}); err != nil {
				t.Fatal(err)
			}
			if action == "key" || action == "marker" {
				if !errors.Is(readRecord(db, nil), errState) {
					t.Fatal("header substitution accepted by existing handle")
				}
			}
			Forget(db)
			if Configure(db, root) == nil || Configure(db, "") == nil {
				t.Fatal("data accepted on startup")
			}
		})
	}
}

func TestSequenceLimitAndEmptyValue(t *testing.T) {
	db := database(t, "", false)
	configure(t, db, root)
	if err := db.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(MarkerBucket()).SetSequence(1<<32 - 2); err != nil {
			return err
		}
		encoded, err := Seal(tx, bucket, row, nil)
		if err != nil {
			return err
		}
		if got, err := Open(tx, bucket, row, encoded); err != nil || len(got) != 0 {
			return errors.New("empty value did not round-trip")
		}
		if _, err := Seal(tx, bucket, row, value); !errors.Is(err, errState) {
			return errors.New("message limit ignored")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestIndependentConcurrentDatabases(t *testing.T) {
	var wg sync.WaitGroup
	for _, key := range []string{root, root, other, ""} {
		db := database(t, "", false)
		configure(t, db, key)
		writeRecord(t, db)
		for range 4 {
			wg.Go(func() {
				for range 10 {
					if err := readRecord(db, nil); err != nil {
						t.Error(err)
					}
				}
			})
		}
	}
	wg.Wait()
}
