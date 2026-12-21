// Package vault authenticates bbolt values using a separate random AES key per
// database. Call Configure before serving and Forget after stopping all users.
package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sync"

	bolt "go.etcd.io/bbolt"
)

const (
	metadata = "\x00ciphermend:state"
	keySlot  = "wrapped-key:v1"
	magic    = "\x00ciphermend:value:"
	version  = magic + "\x01"
	keySize  = 32
)

var (
	errState  = errors.New("state encryption key missing, incorrect, or data failed authentication")
	errLegacy = errors.New("state encryption requires a new empty database; protect existing state with an encrypted volume")
	active    sync.Map // *bolt.DB -> *vault, installed only after successful verification
)

type vault struct {
	aead    cipher.AEAD
	wrapped []byte
}

// MarkerBucket is reserved for the authenticated, wrapped data key.
func MarkerBucket() []byte { return []byte(metadata) }

// Forget drops the reference to this handle's data key. It does not change
// the on-disk format or authorize further access to an encrypted database.
func Forget(db *bolt.DB) { active.Delete(db) }

func gcm(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errState
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func rootKey(encoded string) (cipher.AEAD, error) {
	if len(encoded) == base64.StdEncoding.EncodedLen(keySize) {
		buf, err := base64.StdEncoding.Strict().DecodeString(encoded)
		defer clear(buf)
		if err == nil && len(buf) == keySize {
			return gcm(buf)
		}
	}
	return nil, errors.New("CIPHERMEND_STATE_KEY must be standard padded base64 encoding 32 bytes")
}

// Configure supports read-only validation of existing databases. An empty key
// permits legacy plaintext only. There is no in-place plaintext conversion:
// rewriting live records would leave plaintext in bbolt free pages and backups.
func Configure(db *bolt.DB, key string) error {
	if db == nil {
		return errState
	}
	var root cipher.AEAD
	if key != "" {
		var err error
		root, err = rootKey(key)
		if err != nil {
			return err
		}
	}
	var v *vault
	err := db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(MarkerBucket())
		if b == nil {
			if _, ok := active.Load(db); ok {
				return errState
			}
			if root != nil {
				if k, _ := tx.Cursor().First(); k != nil || tx.ID() != 1 || db.IsReadOnly() {
					return errLegacy
				}
				return nil
			}
			return verifyRecords(tx, nil)
		}
		if root == nil {
			return errState
		}
		cur := b.Cursor()
		k, wrapped := cur.First()
		if string(k) != keySlot || len(wrapped) != keySize+root.Overhead() {
			return errState
		}
		if next, _ := cur.Next(); next != nil {
			return errState
		}
		key, err := root.Open(nil, nil, wrapped, []byte(metadata+keySlot))
		if err != nil {
			return errState
		}
		defer clear(key)
		aead, err := gcm(key)
		if err != nil {
			return err
		}
		v = &vault{aead: aead, wrapped: bytes.Clone(wrapped)}
		return verifyRecords(tx, v)
	})
	if err != nil || root == nil {
		return err
	}
	if v == nil {
		dataKey := make([]byte, keySize)
		defer clear(dataKey)
		if _, err := rand.Read(dataKey); err != nil {
			return err
		}
		aead, err := gcm(dataKey)
		if err != nil {
			return err
		}
		v = &vault{aead: aead, wrapped: root.Seal(nil, nil, dataKey, []byte(metadata+keySlot))}
		if err := db.Update(func(tx *bolt.Tx) error {
			// A fresh bbolt database has committed transaction 1. Refuse a
			// writer racing initialization, including a create/delete cycle.
			if k, _ := tx.Cursor().First(); k != nil || tx.ID() != 2 {
				return errLegacy
			}
			b, err := tx.CreateBucket(MarkerBucket())
			if err != nil {
				return err
			}
			return b.Put([]byte(keySlot), v.wrapped)
		}); err != nil {
			return err
		}
	}
	active.Store(db, v)
	return nil
}

// Application state consists of flat buckets. Verify all records before
// serving, including detection of ciphertext with a missing key bucket.
func verifyRecords(tx *bolt.Tx, v *vault) error {
	return tx.ForEach(func(name []byte, b *bolt.Bucket) error {
		if string(name) == metadata {
			return nil
		}
		return b.ForEach(func(k, data []byte) error {
			if data == nil {
				return errState
			}
			plain, err := v.open(name, k, data)
			if v != nil {
				clear(plain)
			}
			return err
		})
	})
}

// Each transaction checks the marker against the handle's original key.
// Unconfigured bbolt callers retain plaintext mode only on unmarked databases.
func lookup(tx *bolt.Tx, bucket, key []byte) (*vault, error) {
	if tx == nil || tx.DB() == nil || len(bucket) == 0 || len(bucket) > bolt.MaxKeySize ||
		string(bucket) == metadata || len(key) == 0 || len(key) > bolt.MaxKeySize {
		return nil, errState
	}
	b := tx.Bucket(MarkerBucket())
	entry, registered := active.Load(tx.DB())
	if b == nil && !registered {
		return nil, nil
	}
	if b == nil || !registered {
		return nil, errState
	}
	v := entry.(*vault)
	if !bytes.Equal(v.wrapped, b.Get([]byte(keySlot))) {
		return nil, errState
	}
	return v, nil
}

// Lengths prevent bucket/key boundary ambiguity, including binary identifiers.
// The exact key includes the repository ID or the operation's unique identity.
func associated(bucket, key []byte) []byte {
	aad := binary.BigEndian.AppendUint32([]byte(version), uint32(len(bucket)))
	aad = append(aad, bucket...)
	aad = binary.BigEndian.AppendUint32(aad, uint32(len(key)))
	return append(aad, key...)
}

// Seal must run in the write transaction storing its result. The persisted
// sequence limits normal writes per random-nonce GCM key.
func Seal(tx *bolt.Tx, bucket, key, value []byte) ([]byte, error) {
	v, err := lookup(tx, bucket, key)
	if err != nil {
		return nil, err
	}
	if v == nil {
		if bytes.HasPrefix(value, []byte(magic)) {
			return nil, errState
		}
		return value, nil
	}
	b := tx.Bucket(MarkerBucket())
	if b.Sequence() >= 1<<32-1 || len(value) > bolt.MaxValueSize-len(version)-v.aead.Overhead() {
		return nil, errState
	}
	if _, err := b.NextSequence(); err != nil {
		return nil, err
	}
	return v.aead.Seal([]byte(version), nil, value, associated(bucket, key)), nil
}

// Open authenticates a stored value at its exact original bucket and key.
// In plaintext mode the returned bytes retain the bbolt transaction lifetime.
func Open(tx *bolt.Tx, bucket, key, data []byte) ([]byte, error) {
	v, err := lookup(tx, bucket, key)
	if err != nil {
		return nil, err
	}
	return v.open(bucket, key, data)
}

func (v *vault) open(bucket, key, data []byte) ([]byte, error) {
	if v == nil {
		if bytes.HasPrefix(data, []byte(magic)) {
			return nil, errState
		}
		return data, nil
	}
	raw, ok := bytes.CutPrefix(data, []byte(version))
	if !ok || len(raw) < v.aead.Overhead() {
		return nil, errState
	}
	out, err := v.aead.Open(nil, nil, raw, associated(bucket, key))
	if err != nil {
		return nil, errState
	}
	return out, nil
}
