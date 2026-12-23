package controller

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/forge"
	bolt "go.etcd.io/bbolt"
)

const maxReviewDB = 128 << 20

var errCheckpoint = errors.New("cannot authenticate Ciphermend checkpoint. Check CIPHERMEND_REVIEW_KEY and the state branch")

type checkpointStore interface {
	ReadCheckpoint(context.Context) (forge.Checkpoint, error)
	SaveCheckpoint(context.Context, string, []byte) (string, error)
}
type checkpoint struct {
	store  checkpointStore
	db     *bolt.DB
	aead   cipher.AEAD
	aad    []byte
	head   string
	failed error
}

func openCheckpoint(ctx context.Context, store checkpointStore, dir string, id int64, key string, initialize bool) (*checkpoint, error) {
	key = strings.TrimRight(key, "\r\n")
	raw, e := base64.StdEncoding.Strict().DecodeString(key)
	defer clear(raw)
	if e != nil || len(raw) != 32 || len(key) != 44 || id <= 0 {
		return nil, errors.New("CIPHERMEND_REVIEW_KEY must encode 32 random bytes as padded base64")
	}
	block, e := aes.NewCipher(raw)
	if e != nil {
		return nil, e
	}
	aead, e := cipher.NewGCMWithRandomNonce(block)
	if e != nil {
		return nil, e
	}
	stored, e := store.ReadCheckpoint(ctx)
	head, encrypted := stored.Head, stored.Data
	if e != nil {
		return nil, e
	}
	c := &checkpoint{store: store, aead: aead, aad: []byte("ciphermend-review-v1/" + strconv.FormatInt(id, 10) + "/"), head: head}
	path := filepath.Join(dir, "review.db")
	if head == "" {
		if !initialize || len(encrypted) != 0 {
			return nil, errors.New("no review state. Only for a new installation, run the workflow manually with initialize enabled")
		}
	} else {
		if len(encrypted) > forge.MaxCheckpoint {
			return nil, errCheckpoint
		}
		payload, e := aead.Open(nil, nil, encrypted, append(c.aad, stored.Parent...))
		if e != nil {
			return nil, errCheckpoint
		}
		z, e := gzip.NewReader(bytes.NewReader(payload))
		if e != nil {
			return nil, errCheckpoint
		}
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return nil, e
		}
		n, copyErr := io.Copy(f, io.LimitReader(z, maxReviewDB+1))
		if errors.Join(copyErr, z.Close(), f.Close()) != nil || n == 0 || n > maxReviewDB {
			return nil, errCheckpoint
		}
	}
	c.db, e = bolt.Open(path, 0600, nil)
	if e != nil {
		return nil, errCheckpoint
	}
	// In particular, never let Init synthesize a fresh ledger from an
	// authenticated file missing its repository binding.
	if head != "" {
		st, e := (&Service{DB: c.db}).load(id)
		if e != nil || st.ID != id || st.Installation != id {
			c.db.Close()
			return nil, errCheckpoint
		}
	}
	return c, nil
}

// Each one-shot review has one writer. Losing a write, even ambiguously,
// disables further sends for this job. Persist reservations before network I/O.
func (c *checkpoint) save(ctx context.Context) error {
	if c.failed != nil {
		return c.failed
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	err := c.db.View(func(tx *bolt.Tx) error {
		if tx.Size() > maxReviewDB {
			return errors.New("Ciphermend review state exceeds 128 MiB")
		}
		_, err := tx.WriteTo(z)
		return err
	})
	if err = errors.Join(err, z.Close()); err == nil {
		ciphertext := c.aead.Seal(nil, nil, buf.Bytes(), append(c.aad, c.head...))
		c.head, err = c.store.SaveCheckpoint(ctx, c.head, ciphertext)
	}
	c.failed = err
	return err
}
