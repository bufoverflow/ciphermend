package inventory

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/registry"
)

// Decision explains a single advisory's applicability to a static occurrence.
// A suggested replacement is never authorization to generate or publish a patch.
type Decision struct {
	ID               string   `json:"id"`
	Occurrence       string   `json:"occurrence"`
	Path             string   `json:"path"`
	Advisory         string   `json:"advisory"`
	Algorithm        string   `json:"algorithm"`
	State            string   `json:"state"`
	Source           string   `json:"source"`
	Priority         string   `json:"priority"`
	Deadline         string   `json:"deadline,omitempty"`
	Action           string   `json:"action"`
	Replacement      string   `json:"replacement,omitempty"`
	Family           string   `json:"family"`
	Reason           string   `json:"reason"`
	Rejected         []string `json:"rejected,omitempty"`
	Language         string   `json:"language"`
	Purpose          string   `json:"purpose"`
	Radius           string   `json:"radius"`
	ContextRequired  bool     `json:"context_required"`
	RegistryDigest   string   `json:"registry_digest"`
	MaxBytes         int64    `json:"max_bytes,omitempty"`
	ReplacementBytes int64    `json:"replacement_bytes,omitempty"`
	verified         [32]byte
}

// Verified checks integrity of live guidance. Persisted JSON never carries
// this binding. Consumers still need to recheck registry freshness and source.
func (d Decision) Verified() bool {
	raw, err := json.Marshal(d)
	return err == nil && d.verified == sha256.Sum256(raw)
}

const maxDecisions = 10000

// ApplyRegistry rebuilds all decisions from a verified snapshot. Bound both
// the join cardinality and serialized size before publishing any decisions.
func (r *Report) ApplyRegistry(reg *registry.Registry, now time.Time, maxBytes int64) error {
	if reg == nil {
		return nil
	}
	r.Registry, r.Decisions = nil, nil
	if now.IsZero() || !reg.Verified() || !reg.Expires.After(now) || maxBytes < 0 {
		return errors.New("invalid registry or policy inputs")
	}
	algorithms := make(map[string]registry.Algorithm, len(reg.Algorithms))
	for _, alg := range reg.Algorithms {
		algorithms[alg.ID] = alg
	}
	active := make(map[string][]registry.Advisory)
	for _, adv := range reg.Advisories {
		if adv.State != "withdrawn" {
			active[adv.Algorithm] = append(active[adv.Algorithm], adv)
		}
	}
	var decisions []Decision
	seen := make(map[string]bool)
	today := now.UTC().Format(time.DateOnly)
	budget := 32 << 20
	for _, use := range r.Uses {
		id := strings.ToUpper(use.Algorithm)
		if len(active[id]) == 0 {
			continue
		}
		if use.ID == "" || seen[use.ID] {
			return errors.New("missing or duplicate inventory occurrence")
		}
		seen[use.ID] = true
		if len(active[id]) > maxDecisions-len(decisions) {
			return errors.New("registry decision limit exceeded")
		}
		for _, adv := range active[id] {
			d := Decision{
				ID:         "policy-" + digest([]byte("ciphermend:decision:v1\x00"+use.ID+"\x00"+adv.ID)),
				Occurrence: use.ID, Path: use.Path, Advisory: adv.ID, Algorithm: id, Family: algorithms[id].Family,
				State: adv.State, Source: adv.Source, Priority: adv.Priority, Deadline: adv.Deadline,
				RegistryDigest: reg.Digest, MaxBytes: maxBytes, Language: use.Language, Purpose: use.Purpose,
				Radius: changeRadius(use), ContextRequired: use.Purpose == "" || strings.Contains(use.Purpose, "unknown") ||
					strings.HasPrefix(use.Evidence, "lexical") || use.Evidence == "possible call by name",
			}
			if d.State == "confirmed" && d.Deadline != "" && d.Deadline <= today {
				d.Priority = "now"
			}
			d.recommend(adv, policyLanguage(use), algorithms, active)
			if d.ContextRequired {
				d.Reason += " Confirm the security context and provider before acting."
			}
			raw, err := json.Marshal(d)
			if err != nil || len(raw) > budget {
				return errors.New("registry decision output exceeds size limit")
			}
			budget -= len(raw)
			d.verified = sha256.Sum256(raw)
			decisions = append(decisions, d)
		}
	}
	slices.SortFunc(decisions, func(a, b Decision) int {
		// "now" sorts before "planned". ISO dates sort in chronological order.
		if a.Priority != b.Priority {
			return cmp.Compare(a.Priority, b.Priority)
		}
		if a.Deadline == "" && b.Deadline != "" {
			return 1
		}
		if a.Deadline != "" && b.Deadline == "" {
			return -1
		}
		return cmp.Or(cmp.Compare(a.Deadline, b.Deadline), cmp.Compare(a.ID, b.ID))
	})
	r.Registry = &RegistryRef{Generation: reg.Generation, Digest: reg.Digest, Expires: reg.Expires}
	r.Decisions = decisions
	return nil
}

func policyLanguage(use Use) string {
	if use.Language == "C/C++" {
		switch strings.ToLower(path.Ext(use.Path)) {
		case ".c":
			return "c"
		case ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx", ".ipp":
			return "cpp"
		default:
			return "" // A shared header alone does not identify a language.
		}
	}
	return strings.ToLower(use.Language)
}

func changeRadius(u Use) string {
	switch {
	case u.Purpose == "transport security", u.Purpose == "key agreement", u.Purpose == "key encapsulation",
		strings.HasPrefix(u.Algorithm, "TLS-"), u.Provider == "crypto/tls":
		return "protocol"
	case u.Language == "Configuration":
		return "configuration"
	case u.Purpose == "signature", u.Purpose == "encryption", u.Purpose == "password hashing", u.Purpose == "message authentication":
		return "format"
	default:
		return "code"
	}
}

func (d *Decision) recommend(adv registry.Advisory, language string, algorithms map[string]registry.Algorithm, active map[string][]registry.Advisory) {
	switch {
	case d.State == "reported":
		d.Action, d.Reason = "review", "The report awaits independent confirmation."
		return
	case adv.Effect == "review":
		d.Action, d.Reason = "review", "The signed advisory requests a review."
		return
	case d.Radius == "protocol":
		d.Action, d.Reason = "design", "Coordinate peer compatibility and a staged protocol rollout."
		return
	}
	source := algorithms[d.Algorithm]
	for _, id := range source.Replacements {
		target, ok := algorithms[id]
		var why string
		switch {
		case !ok:
			why = "unknown target"
		case len(active[id]) > 0:
			why = "active advisory"
		case target.Classical < source.Classical:
			why = "lower classical rating"
		case target.Quantum < source.Quantum:
			why = "lower quantum rating"
		case !slices.Contains(target.Languages, language):
			why = "no approved implementation for this language"
		case d.MaxBytes > 0 && target.Bytes == 0:
			why = "unknown size under a byte limit"
		case d.MaxBytes > 0 && target.Bytes > d.MaxBytes:
			why = "exceeds the byte limit"
		default:
			d.Action, d.Replacement, d.ReplacementBytes = "replace", id, target.Bytes
			d.Reason = "First eligible registry choice. Verify compatibility and measured costs before migration."
			return
		}
		d.Rejected = append(d.Rejected, id+" — "+why)
	}
	d.Action, d.Reason = "design", "No eligible replacement. Prepare a migration design."
}
