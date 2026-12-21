package controller

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bufoverflow/ciphermend/internal/config"
	"github.com/bufoverflow/ciphermend/internal/inventory"
	"github.com/bufoverflow/ciphermend/internal/model"
	"github.com/bufoverflow/ciphermend/internal/repair"
	"github.com/bufoverflow/ciphermend/internal/vault"
	bolt "go.etcd.io/bbolt"
)

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("POST /v1/github/webhooks", s.webhook)
	mux.HandleFunc("POST /v1/worker-sessions/exchange", s.exchange)
	mux.HandleFunc("/v1/jobs/{job}/{operation}", s.job)
	mux.HandleFunc("/v1/repositories/{id}/{view}", s.repoAPI)
	mux.HandleFunc("GET /v1/installations/{id}/inventory", s.portfolioAPI)
	mux.HandleFunc("GET /v1/findings/{finding}", s.finding)
	mux.HandleFunc("POST /v1/findings/{finding}/suppressions", s.finding)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		mux.ServeHTTP(w, r)
	})
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, reason string) {
	respond(w, status, map[string]string{"error": reason})
}
func decode(w http.ResponseWriter, r *http.Request, n int64, dest any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, n))
	d.DisallowUnknownFields()
	if d.Decode(dest) != nil || d.Decode(new(any)) != io.EOF {
		fail(w, 400, "invalid_body")
		return false
	}
	return true
}
func authorized(r *http.Request, token string) bool {
	return len(token) >= 24 && hmac.Equal([]byte("Bearer "+token), []byte(r.Header.Get("Authorization")))
}
func (s *Service) repoAPI(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || !authorized(r, s.Grants[id].token) {
		fail(w, 403, "forbidden")
		return
	}
	st, err := s.load(id)
	if err != nil || st.Disabled {
		fail(w, 403, "inactive")
		return
	}
	view := r.PathValue("view")
	if r.Method == "POST" && view == "reviews" {
		k := r.Header.Get("Idempotency-Key")
		if len(k) == 0 || len(k) > 128 {
			fail(w, 400, "idempotency_key_required")
			return
		}
		err = s.event(fmt.Sprintf("manual:%d:%s", id, k), "manual", func(tx *bolt.Tx) error {
			cur, e := read(tx, id)
			if e != nil {
				return e
			}
			cur.enqueue("manual")
			cur.NextAttempt = time.Time{}
			return write(tx, cur)
		})
		if err != nil {
			fail(w, 500, "enqueue_failed")
			return
		}
		respond(w, 202, map[string]string{"status": "accepted"})
		return
	}
	if r.Method != "GET" {
		fail(w, 405, "method")
		return
	}
	switch view {
	case "status":
		report := st.Report
		st.Report = inventory.Report{}
		respond(w, 200, map[string]any{"repository": st, "coverage": report.Coverage, "uses": len(report.Uses), "findings": len(report.Findings), "gaps": len(report.Gaps)})
	case "inventory":
		if r.URL.Query().Get("format") == "cbom" {
			body, e := inventory.CBOM(st.Report)
			if e != nil {
				fail(w, 500, "export_failed")
				return
			}
			w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
			_, _ = w.Write(body)
			return
		}
		respond(w, 200, st.Report)
	case "audit":
		rows, e := s.audit(id)
		if e != nil {
			fail(w, 403, "audit_unavailable")
			return
		}
		respond(w, 200, rows)
	case "release-plan":
		respond(w, 200, releases(st, time.Now().UTC()))
	case "findings":
		respond(w, 200, st.Report.Findings)
	case "budget":
		limit, _ := st.Config.Budget.Monthly.Nanos()
		ledger := model.Ledger{DB: s.DB}
		period, e := ledger.Status(id, limit, time.Now())
		ops, e2 := ledger.Pending(id)
		if e != nil || e2 != nil {
			fail(w, 500, "budget_unavailable")
			return
		}
		respond(w, 200, map[string]any{"period": period, "unresolved": ops, "deferred": st.Deferred})
	default:
		fail(w, 404, "unknown_view")
	}
}
func (s *Service) finding(w http.ResponseWriter, r *http.Request) {
	var repoID int64
	for id, g := range s.Grants {
		if authorized(r, g.token) {
			repoID = id
			break
		}
	}
	if repoID == 0 {
		fail(w, 403, "forbidden")
		return
	}
	st, e := s.load(repoID)
	if e != nil || st.Disabled {
		fail(w, 403, "inactive")
		return
	}
	id := r.PathValue("finding")
	for _, f := range st.Report.Findings {
		if f.ID != id {
			continue
		}
		if r.Method == "GET" {
			respond(w, 200, f)
			return
		}
		var entry config.Ignore
		if !decode(w, r, 8<<10, &entry) {
			return
		}
		if strings.TrimSpace(entry.Reason) == "" || entry.RuleID != "" || entry.FindingID != "" && entry.FindingID != id {
			fail(w, 422, "invalid_suppression")
			return
		}
		entry.FindingID = id
		err := s.update(repoID, func(c *State) error {
			if c.Disabled {
				return errRevoked
			}
			if c.Suppressions == nil {
				c.Suppressions = map[string]config.Ignore{}
			}
			c.Suppressions[id] = entry
			c.Fence++
			c.Running = false
			c.enqueue("policy")
			return nil
		})
		if err != nil {
			fail(w, 409, "stale_input")
			return
		}
		s.cancel(repoID)
		respond(w, 201, entry)
		return
	}
	fail(w, 404, "not_found")
}

type repoEvent struct {
	ID     int64
	Name   string `json:"full_name"`
	Branch string `json:"default_branch"`
}
type eventBody struct {
	Action, Ref  string
	Installation struct{ ID int64 }
	Repository   repoEvent
	Repositories []repoEvent
	Added        []repoEvent `json:"repositories_added"`
	Removed      []repoEvent `json:"repositories_removed"`
	PR           struct {
		Number int
		Head   struct {
			Ref  string
			Repo repoEvent
		}
		Merged bool
	} `json:"pull_request"`
	Sender struct{ Login, Type string }
	Issue  struct {
		Number int
		Pull   *struct{} `json:"pull_request"`
	}
	Comment struct {
		ID   int64
		Body string
		User struct{ Login, Type string }
	}
}

var conflict = errors.New("delivery conflict")

func (s *Service) event(delivery, digest string, f func(*bolt.Tx) error) error {
	return s.DB.Update(func(tx *bolt.Tx) error {
		b, e := tx.CreateBucketIfNotExists(events)
		if e != nil {
			return e
		}
		key := []byte(repair.Hash([]byte(delivery)))
		if b.Get([]byte(delivery)) != nil {
			key = []byte(delivery)
		}
		if stored := b.Get(key); stored != nil {
			prev, e := vault.Open(tx, events, key, stored)
			if e != nil {
				return e
			}
			if string(prev) != digest {
				return conflict
			}
			return nil
		}
		if e = f(tx); e != nil {
			return e
		}
		data, e := vault.Seal(tx, events, key, []byte(digest))
		if e != nil {
			return e
		}
		return b.Put(key, data)
	})
}
func (s *Service) webhook(w http.ResponseWriter, r *http.Request) {
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 10<<20))
	sig, ok := strings.CutPrefix(r.Header.Get("X-Hub-Signature-256"), "sha256=")
	dec, err := hex.DecodeString(sig)
	mac := hmac.New(sha256.New, s.Secret)
	mac.Write(raw)
	if e != nil || err != nil || !ok || !hmac.Equal(mac.Sum(nil), dec) {
		fail(w, 401, "invalid_signature")
		return
	}
	key := r.Header.Get("X-GitHub-Delivery")
	kind := r.Header.Get("X-GitHub-Event")
	var payload eventBody
	if key == "" || len(key) > 128 || kind == "" || json.Unmarshal(raw, &payload) != nil {
		fail(w, 400, "invalid_event")
		return
	}
	if kind == "issue_comment" && s.C.Paused {
		respond(w, 202, map[string]bool{"accepted": false})
		return
	}
	if kind == "issue_comment" {
		s.comment(w, r, payload)
		return
	}
	var cancel []int64
	err = s.event("github:"+key, kind+":"+repair.Hash(raw), func(tx *bolt.Tx) error {
		for id, g := range s.Grants {
			if kind != "security_advisory" && payload.Installation.ID != g.Installation {
				continue
			}
			st, e := read(tx, id)
			if e != nil {
				return e
			}
			reason := ""
			switch kind {
			case "installation":
				switch payload.Action {
				case "suspend", "deleted":
					reason = "disable"
				case "created", "unsuspend":
					for _, repo := range payload.Repositories {
						if repo.ID == id && repo.Name == g.Name {
							reason = "enable"
						}
					}
				}
			case "installation_repositories":
				for _, v := range payload.Removed {
					if v.ID == id {
						reason = "disable"
					}
				}
				for _, v := range payload.Added {
					if v.ID == id && v.Name == g.Name {
						reason = "enable"
					}
				}
			case "security_advisory":
				if st.Config.Reviews.Advisory {
					reason = "advisory"
				}
			default:
				if payload.Repository.ID != id {
					continue
				}
				switch kind {
				case "push":
					if payload.Ref == "refs/heads/"+payload.Repository.Branch && payload.Repository.Branch != "" {
						reason = "push"
					}
				case "pull_request":
					if payload.PR.Head.Repo.ID == id && payload.PR.Number > 0 && strings.HasPrefix(payload.PR.Head.Ref, "ciphermend/") && (payload.Action == "closed" || payload.Action == "reopened" || payload.Action == "synchronize" && !strings.HasSuffix(payload.Sender.Login, "[bot]")) {
						for _, rec := range st.Records {
							if rec.Delivery.Number == payload.PR.Number {
								reason = "pull_request"
								break
							}
						}
					}
				case "dependabot_alert", "repository_advisory":
					if st.Config.Reviews.Advisory {
						reason = "advisory"
					}
				case "repository":
					if payload.Action == "deleted" || payload.Action == "transferred" || payload.Action == "archived" || payload.Action == "renamed" {
						reason = "disable"
					}
				}
			}
			if reason == "" {
				continue
			}
			if reason == "disable" {
				if e := clearAudit(tx, id); e != nil {
					return e
				}
				if e := model.PurgeResponses(tx, id); e != nil {
					return e
				}
				st = State{ID: id, Installation: g.Installation, Name: g.Name, Disabled: true, Fence: st.Fence + 1, Status: "inactive", Config: config.Defaults(), Records: map[string]Record{}}
				cancel = append(cancel, id)
			} else {
				if reason == "enable" {
					st.Disabled = false
				}
				if kind == "security_advisory" && !st.Disabled && st.AdvisoryQueued.IsZero() {
					st.AdvisoryQueued = time.Now().UTC()
				}
				st.enqueue(reason)
			}
			if e = write(tx, st); e != nil {
				return e
			}
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, conflict) {
			fail(w, 409, "delivery_conflict")
		} else {
			fail(w, 500, "persistence_failed")
		}
		return
	}
	for _, id := range cancel {
		s.cancel(id)
		s.Grants[id].cache.Clear()
	}
	respond(w, 202, map[string]bool{"accepted": true})
}
