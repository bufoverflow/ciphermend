package inventory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

type packageID struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type record struct {
	ID, Modified, Withdrawn string
	Aliases                 []string
	Affected                []struct {
		Package  packageID
		Versions []string
		Ranges   []struct {
			Type   string
			Events []map[string]string
		}
	}
	digest string
}

type query struct {
	Package   packageID `json:"package"`
	Version   string    `json:"version"`
	PageToken string    `json:"page_token,omitempty"`
}

const maxRecords = 256

var validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,127}$`)

func parseRecord(data []byte) (record, error) {
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil || !validID.MatchString(rec.ID) || len(rec.Aliases) > 128 {
		return rec, errors.New("invalid advisory record")
	}
	for _, id := range rec.Aliases {
		if !validID.MatchString(id) {
			return rec, errors.New("invalid advisory alias")
		}
	}
	if rec.Modified != "" {
		if _, err := time.Parse(time.RFC3339, rec.Modified); err != nil {
			return rec, errors.New("invalid OSV modification date")
		}
	}
	rec.digest = digest(data)
	return rec, nil
}

func fromCatalog(data []byte) ([]record, error) {
	var items []json.RawMessage
	if len(data) > 16<<20 || json.Unmarshal(data, &items) != nil || items == nil || len(items) > maxRecords {
		return nil, errors.New("expected bounded JSON array of OSV records")
	}
	seen := make(map[string]bool)
	var records []record
	for _, item := range items {
		rec, err := parseRecord(item)
		if err != nil {
			return nil, err
		}
		if seen[rec.ID] {
			return nil, errors.New("duplicate OSV record")
		}
		seen[rec.ID] = true
		records = append(records, rec)
	}
	return records, nil
}

type osvClient struct {
	client    http.Client
	base      string
	remaining int
}

func (c *osvClient) request(ctx context.Context, method, endpoint string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("invalid OSV request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("OSV request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(min(c.remaining, 2<<20))+1))
	c.remaining -= len(data)
	if err != nil || len(data) > 2<<20 || c.remaining < 0 {
		return nil, errors.New("incomplete or excessive OSV response")
	}
	return data, nil
}

func fetchRecords(ctx context.Context, opts Options, queries []query) ([]record, error) {
	u, err := url.Parse(opts.OSVURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && net.ParseIP(u.Hostname()).IsLoopback())) {
		return nil, errors.New("OSV requires a trusted HTTPS base URL or loopback test server")
	}
	if len(queries) > maxRecords {
		return nil, errors.New("too many OSV queries")
	}
	c := osvClient{base: strings.TrimSuffix(strings.TrimRight(opts.OSVURL, "/"), "/v1") + "/v1", remaining: 16 << 20}
	if opts.Client != nil {
		c.client = *opts.Client
	}
	c.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if c.client.Timeout <= 0 || c.client.Timeout > 10*time.Second {
		c.client.Timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	// A stale replica must not reverse a correction or withdrawal advertised
	// by a newer batch response. Keep the newest timestamp across all pages.
	ids := make(map[string]time.Time)
	for _, id := range opts.PreviousIDs {
		if !validID.MatchString(id) {
			return nil, errors.New("invalid previous OSV ID")
		}
		ids[id] = time.Time{}
		if len(ids) > maxRecords {
			return nil, errors.New("too many previous OSV identifiers")
		}
	}
	// Each result has an independent cursor. Reissue only incomplete queries.
	seen := make(map[query]bool)
	for page := 0; len(queries) > 0; page++ {
		if page >= 16 {
			return nil, errors.New("OSV pagination limit reached")
		}
		body, err := json.Marshal(map[string][]query{"queries": queries})
		if err != nil {
			return nil, err
		}
		data, err := c.request(ctx, http.MethodPost, "/querybatch", body)
		if err != nil {
			return nil, err
		}
		var batch struct {
			Results []*struct {
				Vulns []struct{ ID, Modified string }
				Next  string `json:"next_page_token"`
			}
		}
		if json.Unmarshal(data, &batch) != nil || len(batch.Results) != len(queries) {
			return nil, errors.New("incomplete OSV batch")
		}
		var next []query
		for i, res := range batch.Results {
			if res == nil {
				return nil, errors.New("null OSV batch result")
			}
			for _, v := range res.Vulns {
				if !validID.MatchString(v.ID) {
					return nil, errors.New("invalid OSV batch ID")
				}
				var modified time.Time
				if v.Modified != "" {
					modified, err = time.Parse(time.RFC3339, v.Modified)
					if err != nil {
						return nil, errors.New("invalid OSV batch timestamp")
					}
				}
				if prior, exists := ids[v.ID]; !exists || modified.After(prior) {
					ids[v.ID] = modified
				}
				if len(ids) > maxRecords {
					return nil, errors.New("OSV record limit reached")
				}
			}
			if res.Next != "" {
				q := queries[i]
				q.PageToken = res.Next
				if seen[q] || len(res.Next) > 4096 {
					return nil, errors.New("invalid OSV pagination token")
				}
				seen[q] = true
				next = append(next, q)
			}
		}
		queries = next
	}
	var records []record
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		data, err := c.request(ctx, http.MethodGet, "/vulns/"+id, nil)
		if err != nil {
			return nil, err
		}
		rec, err := parseRecord(data)
		if err != nil || rec.ID != id {
			return nil, errors.New("invalid or mismatched OSV record")
		}
		if stamp, err := time.Parse(time.RFC3339, rec.Modified); !ids[id].IsZero() && (err != nil || stamp.Before(ids[id])) {
			return nil, errors.New("OSV record older than batch result")
		}
		records = append(records, rec)
	}
	return records, nil
}
