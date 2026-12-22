package inventory

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"path"
	"slices"

	js "github.com/grafana/sobek/ast"
)

// ContextChunk is a local index, not a provider request. Uses indexes Report.Uses
// from zero. Caller identities are opaque, and no new symbols, paths, source or
// literal values are included. Scope any cache by repository and model policy.
type ContextChunk struct {
	ID        string        `json:"id"`
	Digest    string        `json:"digest"`
	Root      string        `json:"root"`
	Uses      []int         `json:"uses"`
	Edges     []ContextEdge `json:"edges,omitempty"`
	Truncated bool          `json:"truncated,omitempty"`
}

type ContextEdge struct {
	Caller string `json:"caller"`
	Callee string `json:"callee"`
}

const (
	maxContextChunks = 512
	maxContextUses   = 32
	maxContextEdges  = 16
	maxContextDepth  = 3
)

// callIndex lives only during Scan. It never retains the parsed syntax trees.
type callIndex struct {
	bodies  map[string]string
	roots   map[string][]int
	order   []string
	goDefs  map[string]string
	calls   []ContextEdge
	bytes   int
	limited bool
}

func newCallIndex() *callIndex {
	return &callIndex{bodies: make(map[string]string), roots: make(map[string][]int), goDefs: make(map[string]string)}
}

func contextID(v any) string {
	b, _ := json.Marshal(v) // Only concrete, non-recursive values below.
	return digest(b)
}

func (g *callIndex) node(fileID, name string, ordinal int, body []byte) string {
	// Nested JS functions can overlap. Bound aggregate hashing independently.
	if len(g.bodies) >= maxEntries || len(body) > maxBytes-g.bytes {
		g.limited = true
		return ""
	}
	g.bytes += len(body)
	id := contextID([]any{"fn-v1", fileID, name, ordinal})
	g.bodies[id] = digest(body)
	return id
}

func (g *callIndex) use(node string, use int) {
	if node == "" {
		return
	}
	if len(g.roots[node]) == 0 {
		g.order = append(g.order, node)
	}
	g.roots[node] = append(g.roots[node], use)
}

func (g *callIndex) call(from, to string) {
	if len(g.calls) >= 2*maxEntries {
		g.limited = true
		return
	}
	if from != "" && to != "" {
		g.calls = append(g.calls, ContextEdge{from, to})
	}
}

func goGroup(file, pkg string) string {
	return contextID([]string{"go", path.Dir(file), pkg})
}

func (g *callIndex) goCall(caller, group string, fun ast.Expr) {
	id, ok := ast.Unparen(fun).(*ast.Ident)
	if !ok || len(id.Name) > 128 || id.Name == "_" || id.Name == "init" {
		return
	}
	// Go's parser resolves local declarations but cannot see sibling files.
	// Never turn a local variable, parameter or type conversion into a caller.
	if id.Obj != nil && id.Obj.Kind != ast.Fun {
		return
	}
	g.call(caller, group+":"+id.Name)
}

func (g *callIndex) javascript(file string, data []byte, mode jsOptions, calls []jsCall, consumers []*jsScope, first int) {
	if len(consumers) == 0 {
		return
	}
	fileID := contextID([]any{"js", file, mode.offset})
	nodes := make(map[js.Expression]string)
	ordinals := make(map[string]int)
	// The function expression links a use to its actual declaration, including
	// nested functions that happen to have identical names.
	for _, q := range calls {
		fn := q.scope.fn
		if _, exists := nodes[fn.expr]; exists {
			continue
		}
		body := data
		switch x := fn.expr.(type) {
		case *js.FunctionLiteral:
			body = []byte(x.Source)
		case *js.ArrowFunctionLiteral:
			body = []byte(x.Source)
		}
		ordinals[fn.consumer]++
		nodes[fn.expr] = g.node(fileID, fn.consumer, ordinals[fn.consumer], body)
	}
	for i, owner := range consumers {
		g.use(nodes[owner.expr], first+i)
	}
	for _, q := range calls {
		id, ok := q.call.Callee.(*js.Identifier)
		if !ok {
			continue
		}
		b := q.scope.lookup(id.Name.String())
		if b != nil && b.init != nil && len(b.path) == 0 {
			g.call(nodes[q.scope.fn.expr], nodes[b.init])
		}
	}
}

func (g *callIndex) finish(ctx context.Context, r *Report) error {
	if len(r.Uses) == 0 {
		return ctx.Err()
	}
	r.Gaps = append(r.Gaps, "Context graphs cover direct calls to same-package Go functions and same-file JavaScript, TypeScript or Python functions. Method dispatch, dynamic calls, other languages and runtime reachability are unresolved.")
	callers := make(map[string][]string)
	for _, e := range g.calls {
		target := e.Callee
		if _, ok := g.bodies[target]; !ok {
			target = g.goDefs[target]
		}
		if target == "" || len(callers[target]) > maxContextEdges || slices.Contains(callers[target], e.Caller) {
			continue
		}
		callers[target] = append(callers[target], e.Caller)
	}
	for target := range callers {
		slices.Sort(callers[target])
	}
	clipped := false
	for _, root := range g.order {
		indexes := g.roots[root]
		for start := 0; start < len(indexes); start += maxContextUses {
			if err := ctx.Err(); err != nil {
				return err
			}
			if len(r.Contexts) == maxContextChunks {
				r.ContextsTruncated = true
				r.Gaps = append(r.Gaps, "Context chunk limit reached. Remaining observations are only in the inventory.")
				return nil
			}
			c := ContextChunk{ID: contextID([]any{"context-v1", root, start}), Root: root, Truncated: g.limited,
				Uses: indexes[start:min(start+maxContextUses, len(indexes))]}
			// Hash observations without indexes or source positions. Edits
			// outside the function can shift both without changing the input.
			uses := make([]Use, 0, len(c.Uses))
			for _, i := range c.Uses {
				u := r.Uses[i]
				u.Line, u.Column = 0, 0
				uses = append(uses, u)
			}
			bodies := g.expand(&c, callers)
			c.Digest = contextID([]any{c.ID, uses, c.Edges, bodies, c.Truncated})
			r.Contexts = append(r.Contexts, c)
			clipped = clipped || c.Truncated
		}
	}
	if clipped || g.limited {
		r.Gaps = append(r.Gaps, fmt.Sprintf("Static caller context limited by scan budget, %d levels or %d edges. Treat partial chunks as incomplete.", maxContextDepth, maxContextEdges))
	}
	return ctx.Err()
}

func (g *callIndex) expand(c *ContextChunk, callers map[string][]string) []string {
	queue := []string{c.Root}
	bodies := []string{g.bodies[c.Root]}
	for depth, start := 0, 0; start < len(queue); depth++ {
		end := len(queue)
		for _, callee := range queue[start:end] {
			for _, caller := range callers[callee] {
				if depth >= maxContextDepth || len(c.Edges) >= maxContextEdges {
					c.Truncated = true
					return bodies
				}
				c.Edges = append(c.Edges, ContextEdge{caller, callee})
				if !slices.Contains(queue, caller) {
					queue = append(queue, caller)
					bodies = append(bodies, g.bodies[caller])
				}
			}
		}
		start = end
	}
	return bodies
}
