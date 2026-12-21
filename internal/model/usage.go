package model

import (
	"bytes"
	"errors"
	"time"

	bolt "go.etcd.io/bbolt"
)

// HasHistory prevents exposing a previous installation's charges or pending
// operations when the same GitHub repository is transferred to a new owner.
func HasHistory(tx *bolt.Tx, id int64) bool {
	prefix := key(id, "")
	for _, name := range [][]byte{operations, periods, suspended} {
		if b := tx.Bucket(name); b != nil {
			if k, _ := b.Cursor().Seek(prefix); bytes.HasPrefix(k, prefix) {
				return true
			}
		}
	}
	return false
}

// UsageIn keeps portfolio reads within the caller's single bbolt snapshot.
func UsageIn(tx *bolt.Tx, id int64, now time.Time) (spent, reserved int64, err error) {
	if id <= 0 || now.IsZero() {
		return 0, 0, errors.New("invalid usage lookup")
	}
	var p Period
	if err := get(tx, periods, key(id, now.UTC().Format("2006-01")), &p); err != nil {
		return 0, 0, err
	}
	if p.Spent < 0 || p.Reserved < 0 {
		return 0, 0, errors.New("invalid usage data")
	}
	return p.Spent, p.Reserved, nil
}

func (op *Operation) purge() {
	op.Purged = true
	op.Answer = ""
	op.Model = ""
	op.Route = route{}
	op.Receipt = nil
	// Preserve tariff limits only until an outstanding charge settles.
	if op.State == "settled" {
		op.Chat = nil
		op.Messages = nil
	}
}

// PurgeResponses drops review content on revocation. Monetary totals
// and unresolved leases survive removal so reinstall cannot reset the budget
// or dispatch a request that was already charged.
func PurgeResponses(tx *bolt.Tx, id int64) error {
	if id <= 0 {
		return errors.New("invalid repository")
	}
	b := tx.Bucket(operations)
	if b == nil {
		return nil
	}
	prefix := key(id, "")
	cur := b.Cursor()
	for k, _ := cur.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); {
		var op Operation
		if err := get(tx, operations, k, &op); err != nil {
			return err
		}
		if op.Purged {
			k, _ = cur.Next()
			continue
		}
		// Retain a receipt tombstone to deny reuse of this operation ID.
		token := bytes.Clone(k)
		op.purge()
		if err := save(tx, operations, token, op); err != nil {
			return err
		}
		k, _ = cur.Seek(append(token, 0))
	}
	return nil
}
