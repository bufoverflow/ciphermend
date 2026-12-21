package controller

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/repair"
	bolt "go.etcd.io/bbolt"
)

type commandRemote interface {
	CanCommand(context.Context, string, int, string) (bool, error)
}
type obsoleteRemote interface {
	CloseObsolete(context.Context, int, string, string) error
}

func parseCommand(text string) string {
	const prefix = "@ciphermend "
	cmd, ok := strings.CutPrefix(strings.TrimSpace(text), prefix)
	if ok {
		switch cmd {
		case "review", "rebase", "recreate", "ignore", "unignore":
			return cmd
		}
	}
	return ""
}

// Only authenticated GitHub issue_comment creation events reach this handler.
// Resolve write membership with a read-only token before taking the DB lock.
func (s *Service) comment(w http.ResponseWriter, r *http.Request, p eventBody) {
	ignored := func() { respond(w, 202, map[string]bool{"accepted": false}) }
	cmd := parseCommand(p.Comment.Body)
	g, ok := s.Grants[p.Repository.ID]
	if !ok || cmd == "" || !g.Publish || p.Installation.ID != g.Installation || p.Action != "created" || p.Issue.Pull == nil || p.Issue.Number <= 0 || p.Comment.ID <= 0 || p.Sender.Type != "User" || p.Sender.Login == "" || p.Comment.User.Login != p.Sender.Login || p.Comment.User.Type != "User" {
		ignored()
		return
	}
	st, e := s.load(g.ID)
	if e != nil || st.Disabled {
		ignored()
		return
	}
	var rec Record
	for _, v := range st.Records {
		if v.Delivery.Number == p.Issue.Number && v.Delivery.Head != "" && v.Delivery.State != "human-adopted" && v.Delivery.State != "merged" {
			if rec.Key != "" {
				ignored()
				return
			}
			rec = v
		}
	}
	if rec.Key == "" || rec.FindingID == "" {
		ignored()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	repo, e := s.Remote(ctx, g)
	if e != nil {
		fail(w, 503, "permission_check_failed")
		return
	}
	auth, ok := repo.(commandRemote)
	if !ok {
		ignored()
		return
	}
	allowed, e := auth.CanCommand(ctx, p.Sender.Login, p.Issue.Number, rec.Delivery.Head)
	if e != nil {
		fail(w, 503, "permission_check_failed")
		return
	}
	if !allowed {
		ignored()
		return
	}
	key := fmt.Sprintf("comment:%d:%d", g.ID, p.Comment.ID)
	applied := false
	e = s.event(key, repair.Digest([]any{p.Sender.Login, p.Issue.Number, cmd}), func(tx *bolt.Tx) error {
		cur, err := read(tx, g.ID)
		if err != nil {
			return err
		}
		saved := cur.Records[rec.Key]
		if cur.Disabled || cur.Fence != st.Fence || saved.Delivery != rec.Delivery || saved.FindingID != rec.FindingID {
			return conflict
		}
		if cmd == "ignore" || cmd == "unignore" {
			if cur.Suppressions == nil {
				cur.Suppressions = map[string]config.Ignore{}
			}
			for _, id := range append([]string{saved.FindingID}, saved.Related...) {
				if cmd == "ignore" {
					cur.Suppressions[id] = config.Ignore{FindingID: id, Reason: "Ignored by an authorized PR command."}
				} else {
					delete(cur.Suppressions, id)
				}
			}
		}
		saved.Recreate = cmd == "recreate"
		cur.Records[rec.Key] = saved
		cur.Fence++
		cur.Running = false
		cur.NextAttempt = time.Time{}
		cur.enqueue("command")
		applied = true
		return write(tx, cur)
	})
	if e != nil {
		fail(w, 409, "stale_command")
		return
	}
	if applied {
		s.cancel(g.ID)
	}
	respond(w, 202, map[string]bool{"accepted": true})
}
