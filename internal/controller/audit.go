package controller

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/bufoverflow/ciphermend/internal/vault"
	bolt "go.etcd.io/bbolt"
)

const (
	auditCapacity = 256
	auditLifetime = 90 * 24 * time.Hour
)

var auditBucket = []byte("review-audit-v1")

// AuditEntry is deliberately a fixed schema. A record's title, identifiers,
// delivery metadata, error details and free-form status never enter the log.
// Validation counts are independent of PR disposition.
type AuditEntry struct {
	At              time.Time `json:"at"`
	Ready           int       `json:"ready"`
	Drafts          int       `json:"drafts"`
	Held            int       `json:"held"`
	Suppressed      int       `json:"suppressed"`
	Validated       int       `json:"validated"`
	Failed          int       `json:"failed"`
	AdvisorySeconds *int64    `json:"public_advisory_review_seconds,omitempty"`
	Replays         int       `json:"public_pr_replays,omitempty"`
	Duplicates      int       `json:"possible_duplicate_prs,omitempty"`
}

// Keep the oldest unserved public delivery across failures and restarts.
// Advisory events received during a run belong to the following review.
func (st *State) requeueAdvisory() {
	if !st.AdvisoryActive.IsZero() && (st.AdvisoryQueued.IsZero() || st.AdvisoryActive.Before(st.AdvisoryQueued)) {
		st.AdvisoryQueued = st.AdvisoryActive
	}
	st.AdvisoryActive = time.Time{}
}

func publicDelivery(r Record) bool {
	return !r.Private && !r.PrivateOnly && r.Upstream == "" && r.AdvisoryID == "" &&
		r.Delivery.Number > 0 && !r.Recreate && r.State == r.Delivery.State &&
		(r.State == "ready-for-review" || r.State == "investigation-draft")
}

func (a *AuditEntry) observeReview(prev, current State) {
	if start := current.AdvisoryActive; !start.IsZero() && !start.After(a.At) {
		seconds := int64(a.At.Sub(start) / time.Second)
		a.AdvisorySeconds = &seconds
	}
	if current.SHA == "" || current.SHA != prev.SHA || current.Policy != prev.Policy {
		return
	}
	for key, rec := range current.Records {
		prior := prev.Records[key]
		if !publicDelivery(rec) || !publicDelivery(prior) || rec.Basis == "" || rec.Basis != prior.Basis {
			continue
		}
		a.Replays++
		if rec.Delivery.Number != prior.Delivery.Number {
			a.Duplicates++
		}
	}
}

func auditSummary(st State, now time.Time) AuditEntry {
	a := AuditEntry{At: now.UTC()}
	for _, r := range st.Records {
		if r.Private || r.PrivateOnly || r.Upstream != "" || r.AdvisoryID != "" {
			continue
		}
		switch r.State {
		case "ready-for-review":
			a.Ready++
		case "investigation-draft":
			a.Drafts++
		case "blocked", "needs-review", "cooldown", "deferred-limit":
			a.Held++
		case "suppressed":
			a.Suppressed++
		case "validated":
			// A read-only review can validate without creating a PR.
		default:
			continue
		}
		if r.Validation != nil {
			if r.Validation.Passed {
				a.Validated++
			} else {
				a.Failed++
			}
		}
	}
	return a
}

// One bounded encrypted value per repository. Filter on reads as well as
// writes, even if the repository has not completed a review in months.
func auditEntries(tx *bolt.Tx, id int64, now time.Time) ([]AuditEntry, error) {
	out := []AuditEntry{}
	b := tx.Bucket(auditBucket)
	if b == nil {
		return out, nil
	}
	key := idKey(id)
	raw := b.Get(key)
	if raw == nil {
		return out, nil
	}
	data, err := vault.Open(tx, auditBucket, key, raw)
	if err != nil || len(data) > 128<<10 || json.Unmarshal(data, &out) != nil || out == nil || len(out) > auditCapacity {
		return nil, errors.New("invalid review audit data")
	}
	cutoff := now.Add(-auditLifetime)
	return slices.DeleteFunc(out, func(entry AuditEntry) bool { return !entry.At.After(cutoff) }), nil
}

func appendAudit(tx *bolt.Tx, st State, entry AuditEntry) error {
	now := entry.At
	if st.ID <= 0 || now.IsZero() {
		return errors.New("invalid audit identity or time")
	}
	if st.Disabled {
		return clearAudit(tx, st.ID)
	}
	entries, err := auditEntries(tx, st.ID, now)
	if err != nil {
		return err
	}
	entries = append(entries, entry)
	if len(entries) > auditCapacity {
		entries = entries[len(entries)-auditCapacity:]
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return err
	}
	key := idKey(st.ID)
	data, err := vault.Seal(tx, auditBucket, key, raw)
	if err != nil {
		return err
	}
	b, err := tx.CreateBucketIfNotExists(auditBucket)
	if err != nil {
		return err
	}
	return b.Put(key, data)
}

func clearAudit(tx *bolt.Tx, id int64) error {
	if b := tx.Bucket(auditBucket); b != nil {
		return b.Delete(idKey(id))
	}
	return nil
}

func (s *Service) audit(id int64) ([]AuditEntry, error) {
	g, ok := s.Grants[id]
	if !ok || g.MirrorFor != 0 || g.ID != id {
		return nil, errRevoked
	}
	var entries []AuditEntry
	err := s.DB.View(func(tx *bolt.Tx) error {
		st, err := read(tx, id)
		if err != nil {
			return err
		}
		if st.Disabled || st.ID != id || st.Installation != g.Installation || st.Name != g.Name {
			return errRevoked
		}
		entries, err = auditEntries(tx, id, time.Now().UTC())
		return err
	})
	return entries, err
}
