package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"time"

	"github.com/bufoverflow/ciphermend/internal/vault"
	bolt "go.etcd.io/bbolt"
)

// Verify only stopped, operator-controlled snapshots. Never start a service
// or contact an external system while checking a restore.
func verifyBackup(fs *flag.FlagSet, args []string, out io.Writer) error {
	path := fs.String("db", "", "offline copy of the controller database")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *path == "" || fs.NArg() != 0 {
		return errors.New("expected -db with a stopped controller snapshot")
	}
	fi, err := os.Lstat(*path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() == 0 {
		return errors.New("expected existing regular backup file")
	}
	db, err := bolt.Open(*path, 0600, &bolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return errors.New("cannot open backup read-only")
	}
	defer db.Close()
	defer vault.Forget(db)
	key := os.Getenv("CIPHERMEND_STATE_KEY")
	if err := vault.Configure(db, key); err != nil {
		return err
	}
	count := 0
	err = db.View(func(tx *bolt.Tx) error {
		corrupt := false
		for e := range tx.Check() {
			if e != nil {
				corrupt = true
			}
		}
		if corrupt {
			return errors.New("backup page check failed")
		}
		return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
			if bytes.Equal(name, vault.MarkerBucket()) {
				return nil
			}
			return b.ForEach(func(k, raw []byte) error {
				data, e := vault.Open(tx, name, k, raw)
				if e != nil || len(data) == 0 || (string(name) != "events-v1" && !json.Valid(data)) {
					return errors.New("backup record validation failed")
				}
				count++
				return nil
			})
		})
	})
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New("backup contains no controller records")
	}
	return json.NewEncoder(out).Encode(map[string]any{"records": count, "encrypted": key != "", "page_check": "passed"})
}
