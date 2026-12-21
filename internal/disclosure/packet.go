// Package disclosure prepares private draft material. It has no publishing,
// network or credential access. Callers must independently authorize both
// repositories and recheck visibility, identity and commits before delivery.
package disclosure

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/forge"
)

// Packet is for the private maintainer channel only. Never expose the advisory
// or its fingerprint in public output. Upstream is a separate, redacted draft.
type Packet struct {
	Advisory forge.Disclosure `json:"advisory"`
	Upstream string           `json:"upstream"`
}

var (
	ownerPattern      = regexp.MustCompile(`^[A-Za-z0-9]+(-[A-Za-z0-9]+)*$`)
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
	commitPattern     = regexp.MustCompile(`^[a-f0-9]{40}$`)
	repairPattern     = regexp.MustCompile(`^[a-f0-9]{32}$`)
	errInvalid        = errors.New("invalid private investigation reference")
)

func validMirror(name string) bool {
	if len(name) > 140 {
		return false
	}
	owner, repo, ok := strings.Cut(name, "/")
	return ok && len(owner) <= 39 && ownerPattern.MatchString(owner) && repositoryPattern.MatchString(repo) &&
		!strings.Contains(repo, "..") && !strings.HasSuffix(repo, ".") && !strings.HasSuffix(strings.ToLower(repo), ".git")
}

// Prepare identifies a particular investigation and its proposed revision.
// Input text from findings, patches or upstream issues is never interpolated.
func Prepare(repoID, mirrorID int64, mirrorName string, pr int, base, head, key string) (Packet, error) {
	if repoID <= 0 || mirrorID <= 0 || repoID == mirrorID || !validMirror(mirrorName) || pr <= 0 ||
		!commitPattern.MatchString(base) || !commitPattern.MatchString(head) || !repairPattern.MatchString(key) {
		return Packet{}, errInvalid
	}
	binding := fmt.Sprintf("ciphermend/disclosure/v1\x00%d\x00%d\x00%s\x00%d\x00%s\x00%s\x00%s", repoID, mirrorID, mirrorName, pr, base, head, key)
	description := fmt.Sprintf(`Private investigation for maintainer review

The proposed change requires independent confirmation. Affected versions, impact and severity are undetermined.

Review the [private investigation PR](https://github.com/%s/pull/%d) and its validation evidence. Confirm the original commit %s and proposed commit %s before relying on the results.

Only a maintainer may decide whether to notify upstream or publish an advisory. Remove private links and internal references before any disclosure.`, mirrorName, pr, base, head)
	return Packet{
		Advisory: forge.Disclosure{
			Key:         fmt.Sprintf("%x", sha256.Sum256([]byte(binding))),
			Summary:     "Private review of a cryptographic implementation change",
			Description: description,
			Ecosystem:   "other",
		},
		Upstream: upstreamDraft,
	}, nil
}

// A fixed outgoing template avoids accidental reuse of private references.
const upstreamDraft = `Confidential draft for human review and delivery only

We are investigating a possible cryptographic implementation issue. We have not confirmed the affected versions, impact or severity.

Please confirm the appropriate private channel for coordinating a review. A maintainer can share independently checked evidence after reviewing it for sensitive information.`
