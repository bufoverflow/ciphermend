// Package native defines the narrow data contract between Actions jobs.
package native

import (
	"os"
	"regexp"
	"time"
)

type Run struct {
	Repository, SHA, RunID, Attempt string
}

func Current() Run {
	return Run{os.Getenv("GITHUB_REPOSITORY_ID"), os.Getenv("GITHUB_SHA"), os.Getenv("GITHUB_RUN_ID"), os.Getenv("GITHUB_RUN_ATTEMPT")}
}

type Summary struct {
	Run
	Completed, Failed, Unsupported, Excluded int
	Uses, Dependencies, Alerts               int
	Partial, OSV                             bool
	Registry                                 string
	Expires                                  time.Time
	AlertsDigest                             string
}

func (s Summary) Valid(now time.Time) bool {
	digits := regexp.MustCompile(`^[1-9][0-9]*$`)
	hash := regexp.MustCompile(`^[0-9a-f]{64}$`)
	return s.Run == Current() && digits.MatchString(s.Repository) && digits.MatchString(s.RunID) &&
		digits.MatchString(s.Attempt) && regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(s.SHA) &&
		min(s.Completed, s.Failed, s.Unsupported, s.Excluded, s.Uses, s.Dependencies, s.Alerts) >= 0 &&
		(s.Registry == "" && s.Expires.IsZero() || hash.MatchString(s.Registry) && now.Before(s.Expires)) &&
		(s.AlertsDigest == "" || hash.MatchString(s.AlertsDigest))
}
