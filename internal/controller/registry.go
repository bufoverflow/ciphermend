package controller

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/registry"
	"github.com/bufoverflow/ciphermend/internal/vault"
	bolt "go.etcd.io/bbolt"
)

var registryBucket = []byte("registry-v1")
var currentRelease = []byte("current")

// A single operator supplies one trust domain to the entire controller.
// Commit the high-water mark separately from review state. A cancelled job,
// failed worker or deleted repository must never permit an older generation.
func (s *Service) trustedRegistry(now time.Time) (*registry.Registry, error) {
	var reg *registry.Registry
	var err error
	if s.C.Registry != "" || s.C.RegistryKey != "" {
		reg, err = registry.Load(s.C.Registry, s.C.RegistryKey, now)
		if err != nil {
			return nil, errors.New("configured registry could not be verified")
		}
	}
	check := func(tx *bolt.Tx) error {
		b := tx.Bucket(registryBucket)
		if b != nil {
			var last inventory.RegistryRef
			data, e := vault.Open(tx, registryBucket, currentRelease, b.Get(currentRelease))
			if e != nil || json.Unmarshal(data, &last) != nil || last.Generation == 0 || reg == nil || reg.Generation < last.Generation || reg.Generation == last.Generation && reg.Digest != last.Digest {
				return errors.New("registry rollback, removal or generation conflict")
			}
			if reg.Generation == last.Generation {
				return nil
			}
		}
		if reg == nil {
			return nil
		}
		if b == nil {
			var e error
			b, e = tx.CreateBucket(registryBucket)
			if e != nil {
				return e
			}
		}
		data, e := json.Marshal(registryRef(reg))
		if e != nil {
			return e
		}
		data, e = vault.Seal(tx, registryBucket, currentRelease, data)
		if e != nil {
			return e
		}
		return b.Put(currentRelease, data)
	}
	if reg == nil {
		err = s.DB.View(check)
	} else {
		err = s.DB.Update(check)
	}
	if err != nil {
		return nil, err
	}
	return reg, nil
}
func registryRef(reg *registry.Registry) *inventory.RegistryRef {
	if reg == nil {
		return nil
	}
	return &inventory.RegistryRef{Generation: reg.Generation, Digest: reg.Digest, Expires: reg.Expires}
}

func (s *Service) registryCurrent(ref *inventory.RegistryRef) bool {
	latest, err := s.trustedRegistry(time.Now().UTC())
	if err != nil {
		return false
	}
	if latest == nil {
		return ref == nil
	}
	return ref != nil && ref.Generation == latest.Generation && ref.Digest == latest.Digest
}

// Reconcile registry changes even with no pushes. A transition to an
// unverifiable registry also schedules withdrawal of earlier approvals.
func (s *Service) registryRevision(now time.Time) string {
	reg, err := s.trustedRegistry(now)
	if err != nil {
		return "unavailable"
	}
	if reg == nil {
		return ""
	}
	return reg.Digest
}
