package controller

import (
	"context"
	"errors"
	"strings"

	"github.com/bufoverflow/ciphermend/internal/disclosure"
	"github.com/bufoverflow/ciphermend/internal/forge"
	"github.com/bufoverflow/ciphermend/internal/repair"
)

type visibility interface {
	Private(context.Context) (bool, error)
}
type advisoryRemote interface {
	LookupAdvisory(context.Context, string) (string, error)
	DraftAdvisory(context.Context, forge.Disclosure) (string, error)
}

var errPrivacy = errors.New("private delivery unavailable")

func privateRepo(ctx context.Context, repo Remote) bool {
	v, ok := repo.(visibility)
	if !ok {
		return false
	}
	hidden, err := v.Private(ctx)
	return err == nil && hidden
}

// No speculative recipe or generated repair may write to an unknown or
// public destination. Explicit private work also requires a hosted grant.
func permitted(p repair.Candidate, g Grant, private bool, backend string) bool {
	if p.Private || g.MirrorFor != 0 {
		return private && p.Private && g.AllowPrivate && g.AllowHosted && backend == "hosted" && p.Goal == nil && p.Signature == nil
	}
	return private || p.Finding.Substantiated && (p.Finding.Advisory != "" || p.Policy != nil && p.Policy.Verified())
}

func (s *Service) mirrorSource(ctx context.Context, g Grant, st *State, repo Remote) (Remote, error) {
	source, ok := s.Grants[g.MirrorFor]
	if !ok || source.ID == g.ID || source.Installation != g.Installation || source.MirrorID != g.ID || source.MirrorFor != 0 ||
		!source.Publish || !g.Publish || !g.AllowPrivate || st.Config.Disclosure.PrivateMirror != g.Name || !privateRepo(ctx, repo) {
		return nil, errPrivacy
	}
	saved, err := s.load(source.ID)
	if err != nil || saved.Disabled || saved.Name != source.Name || saved.Installation != source.Installation {
		return nil, errPrivacy
	}
	upstream, err := s.Remote(ctx, source)
	if err != nil {
		return nil, errPrivacy
	}
	// The private snapshot must be an exact, operator-synchronized mirror.
	head, err := upstream.Head(ctx)
	if err != nil || head != st.SHA {
		return nil, errPrivacy
	}
	return upstream, nil
}

// Reserve the advisory before the network call. After a crash or ambiguous
// response, only a read can recover it. Never repeat an uncertain POST.
func (s *Service) submitDraft(ctx context.Context, st *State, repo Remote, d forge.Disclosure) (string, error) {
	api, ok := repo.(advisoryRemote)
	if !ok || d.Key == "" {
		return "", errPrivacy
	}
	var previous string
	err := s.update(st.ID, func(cur *State) error {
		if cur.Disabled || cur.Fence != st.Fence {
			return errRevoked
		}
		if cur.Drafts == nil {
			cur.Drafts = map[string]string{}
		}
		previous = cur.Drafts[d.Key]
		if previous == "" {
			cur.Drafts[d.Key] = "pending"
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	var id string
	switch previous {
	case "":
		id, err = api.DraftAdvisory(ctx, d)
	case "pending":
		id, err = api.LookupAdvisory(ctx, d.Key)
	default:
		return previous, nil
	}
	if err != nil || !strings.HasPrefix(id, "GHSA-") {
		return "", errPrivacy
	}
	err = s.update(st.ID, func(cur *State) error {
		if cur.Disabled || cur.Fence != st.Fence || cur.Drafts[d.Key] != "pending" {
			return errRevoked
		}
		cur.Drafts[d.Key] = id
		return nil
	})
	return id, err
}

func (s *Service) privateAdvisory(ctx context.Context, g Grant, st *State, repo Remote, rec *Record) error {
	d := rec.Delivery
	if d.State != "investigation-draft" || g.MirrorFor == 0 {
		return nil
	}
	upstream, err := s.mirrorSource(ctx, g, st, repo)
	if err != nil {
		return err
	}
	packet, err := disclosure.Prepare(g.MirrorFor, g.ID, g.Name, d.Number, st.SHA, d.Head, rec.Key)
	if err != nil {
		return errPrivacy
	}
	rec.Upstream = packet.Upstream
	rec.AdvisoryID, err = s.submitDraft(ctx, st, upstream, packet.Advisory)
	return err
}
