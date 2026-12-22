package inventory

import (
	"context"
	"sync"
)

// SourceCache belongs to a single repository grant. A process restart replaces
// the parser and its cache together. Only successful source parses are reused.
// Dependencies, advisory decisions and graph resolution are always recomputed.
type SourceCache struct {
	mu    sync.Mutex
	files map[string]sourceFacts
	epoch uint64
}
type sourceFacts struct {
	digest string
	uses   []Use
	gaps   []string
	graph  *callIndex
}
type scanCache struct {
	epoch        uint64
	old, next    map[string]sourceFacts
	bytes, items int
	python       *pythonParser
}

func (sc *scanCache) close() {
	if sc.python != nil {
		sc.python.close()
	}
}

func (c *SourceCache) begin(full bool) scanCache {
	if c == nil {
		return scanCache{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := scanCache{epoch: c.epoch, next: make(map[string]sourceFacts)}
	if !full {
		out.old = c.files
	}
	return out
}
func (c *SourceCache) commit(sc scanCache) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.epoch == sc.epoch {
		c.files = sc.next
	}
}
func (r *Report) source(ctx context.Context, name, kind string, data []byte, sc *scanCache) error {
	var err error
	key := ""
	if sc.next != nil {
		key = digest(data)
	}
	facts, hit := sc.old[name]
	if !hit || key != facts.digest {
		local := Report{graph: newCallIndex()}
		switch kind {
		case ".go":
			err = local.goSource(name, data)
		case ".js", ".mjs", ".cjs", ".jsx":
			err = local.javascript(ctx, name, data, jsOptions{module: kind != ".cjs"})
		case ".ts", ".tsx", ".mts", ".cts":
			err = local.typescript(ctx, name, data, kind == ".tsx")
		case ".html", ".htm":
			err = local.htmlSource(ctx, name, data)
		case ".py", ".pyw":
			if sc.python == nil {
				sc.python = startPython(ctx)
			}
			err = local.pythonSource(sc.python, name, data)
		case ".c", ".h", ".cpp", ".cc", ".hpp":
			local.otherSource(name, kind, data)
		default:
			err = local.portableSource(name, kind, data)
		}
		facts = sourceFacts{key, local.Uses, local.Gaps, local.graph}
	}
	if err == nil && sc.next != nil {
		items := len(facts.uses) + len(facts.gaps) + len(facts.graph.bodies) + len(facts.graph.calls)
		if len(sc.next) < 2048 && sc.bytes+len(data) <= 8<<20 && sc.items+items <= 10000 {
			sc.bytes += len(data)
			sc.items += items
			sc.next[name] = facts
		}
	}
	r.Gaps = append(r.Gaps, facts.gaps...)
	first := len(r.Uses)
	if first+len(facts.uses) > maxEntries {
		r.ContextsTruncated = true
		r.Uses = append(r.Uses, facts.uses[:maxEntries-first]...)
		return err
	}
	r.Uses = append(r.Uses, facts.uses...)
	r.graph.merge(facts.graph, first)
	return err
}

func (g *callIndex) merge(file *callIndex, first int) {
	if len(g.bodies)+len(file.bodies) > maxEntries || g.bytes+file.bytes > maxBytes || len(g.calls)+len(file.calls) > 2*maxEntries {
		g.limited = true
		return
	}
	g.bytes += file.bytes
	g.limited = g.limited || file.limited
	for id, b := range file.bodies {
		g.bodies[id] = b
	}
	for _, id := range file.order {
		for _, i := range file.roots[id] {
			g.use(id, first+i)
		}
	}
	for k, id := range file.goDefs {
		if _, exists := g.goDefs[k]; exists {
			id = ""
		}
		g.goDefs[k] = id
	}
	g.calls = append(g.calls, file.calls...)
}

// Clear invalidates in-flight writes as well as cached facts on revocation.
func (c *SourceCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.epoch++
	c.files = nil
}
