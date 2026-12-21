package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

type cgNode struct {
	ID    int64
	Kind  string
	State string
}

type cgEdge struct {
	From int64
	Rel  string
	To   int64
}

type coldParams struct {
	R int
	K int
}

func defaultColdParams() coldParams {
	p := coldParams{R: 6, K: 2}
	assert.That(p.R > 0, "cold debounce rounds must be positive")
	assert.That(p.K >= 2, "cold minimum block size must be at least two")
	return p
}

type coldGraph struct {
	nodes    map[int64]cgNode
	children map[int64][]int64
	parents  map[int64][]int64
}

func newColdGraph(nodes []cgNode, edges []cgEdge) *coldGraph {
	g := &coldGraph{
		nodes:    make(map[int64]cgNode, len(nodes)),
		children: map[int64][]int64{},
		parents:  map[int64][]int64{},
	}
	for _, n := range nodes {
		g.nodes[n.ID] = n
	}
	for _, e := range edges {
		if e.Rel == db.RelCovers {
			continue
		}
		if _, ok := g.nodes[e.From]; !ok {
			continue
		}
		if _, ok := g.nodes[e.To]; !ok {
			continue
		}
		g.children[e.From] = append(g.children[e.From], e.To)
		g.parents[e.To] = append(g.parents[e.To], e.From)
	}
	assert.That(g.nodes != nil && g.children != nil && g.parents != nil, "cold graph maps must be initialized")
	assert.That(len(g.nodes) <= len(nodes), "indexed nodes cannot exceed input")
	return g
}

func isLiveIntent(n cgNode) bool {
	if n.Kind != db.KindIntent {
		return false
	}
	switch n.State {
	case "open", "running", "paused":
		assert.That(n.Kind == db.KindIntent, "live node must be an intent")
		return true
	}
	return false
}

func foldableKind(k string) bool {
	fold := k == db.KindIntent || k == db.KindFact
	assert.That(!fold || k != "", "foldable kind must not be empty")
	return fold
}

// hotSet marks all live intents, their upstream ancestors, and their direct children hot.
func (g *coldGraph) hotSet() map[int64]bool {
	assert.That(g != nil, "cold graph must not be nil")
	hot := map[int64]bool{}
	var stack []int64
	for _, n := range g.nodes {
		if isLiveIntent(n) {
			stack = append(stack, n.ID)
		}
	}
	for len(stack) > 0 {
		id := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if hot[id] {
			continue
		}
		hot[id] = true
		stack = append(stack, g.parents[id]...)
	}
	for _, n := range g.nodes {
		if isLiveIntent(n) {
			for _, c := range g.children[n.ID] {
				hot[c] = true
			}
		}
	}
	assert.That(len(hot) <= len(g.nodes), "hot set cannot exceed total graph nodes")
	return hot
}

func (g *coldGraph) structuralCold(hot map[int64]bool) map[int64]bool {
	assert.That(g != nil, "cold graph must not be nil")
	cold := map[int64]bool{}
	for id, n := range g.nodes {
		if foldableKind(n.Kind) && !hot[id] {
			cold[id] = true
		}
	}
	assert.That(len(cold) <= len(g.nodes), "cold set cannot exceed total graph nodes")
	return cold
}

type stampOp struct {
	ID    int64
	Set   bool
	Round int64
}

func computeStampOps(structCold map[int64]bool, coldSince map[int64]*int64, roundNo int64) []stampOp {
	var ops []stampOp
	seen := map[int64]bool{}
	for id := range structCold {
		seen[id] = true
		if coldSince[id] == nil {
			ops = append(ops, stampOp{ID: id, Set: true, Round: roundNo})
		}
	}
	for id, cs := range coldSince {
		if cs != nil && !seen[id] {
			ops = append(ops, stampOp{ID: id, Set: false})
		}
	}
	sort.Slice(ops, func(i, j int) bool { return ops[i].ID < ops[j].ID })
	assert.That(len(ops) <= len(structCold)+len(coldSince), "stamp op count must stay bounded")
	return ops
}

func (g *coldGraph) eligibleCold(structCold map[int64]bool, coldSince map[int64]*int64, roundNo int64, p coldParams) map[int64]bool {
	assert.That(g != nil, "cold graph must not be nil")
	assert.That(p.R >= 0, "cold debounce rounds must be non-negative")
	out := map[int64]bool{}
	for id := range structCold {
		if cs := coldSince[id]; cs != nil && roundNo-*cs >= int64(p.R) {
			out[id] = true
		}
	}
	assert.That(len(out) <= len(structCold), "eligible cold set must be a subset of structural cold")
	return out
}

type block struct {
	Members []int64
	Anchors []int64
}

// group partitions set into connected cold blocks of size >= p.K.
func (g *coldGraph) group(set map[int64]bool, p coldParams) []block {
	assert.That(g != nil, "cold graph must not be nil")
	assert.That(p.K >= 1, "cold minimum block size must be positive")
	uf := newUnionFind(set)
	for from := range set {
		for _, to := range g.children[from] {
			if set[to] {
				uf.union(from, to)
			}
		}
	}
	g.rescueSameParentSingletons(uf)
	blocks := g.collectBlocks(uf, p.K)
	assert.That(len(blocks) <= len(set), "block count cannot exceed input set")
	return blocks
}

func (g *coldGraph) rescueSameParentSingletons(uf *unionFind) {
	assert.That(g != nil, "cold graph must not be nil")
	assert.That(uf != nil, "union-find must not be nil")
	byParent := map[int64][]int64{}
	for _, ids := range uf.components() {
		if len(ids) != 1 {
			continue
		}
		s := ids[0]
		for _, par := range g.parents[s] {
			if g.nodes[par].Kind == db.KindDigest {
				continue
			}
			byParent[par] = append(byParent[par], s)
		}
	}
	for _, sibs := range byParent {
		if len(sibs) < 2 {
			continue
		}
		for i := 1; i < len(sibs); i++ {
			uf.union(sibs[0], sibs[i])
		}
	}
}

func (g *coldGraph) collectBlocks(uf *unionFind, minSize int) []block {
	assert.That(g != nil, "cold graph must not be nil")
	assert.That(uf != nil, "union-find must not be nil")
	assert.That(minSize >= 1, "minimum block size must be positive")
	var blocks []block
	for _, ids := range uf.components() {
		if len(ids) < minSize {
			continue
		}
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		blocks = append(blocks, block{Members: ids, Anchors: g.externalAnchors(ids)})
	}
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].Members[0] < blocks[j].Members[0] })
	assert.That(len(blocks) <= len(uf.parent), "emitted blocks cannot exceed element count")
	return blocks
}

func (g *coldGraph) externalAnchors(ids []int64) []int64 {
	assert.That(g != nil, "cold graph must not be nil")
	assert.That(len(ids) > 0, "member IDs must not be empty")
	memberSet := make(map[int64]bool, len(ids))
	for _, m := range ids {
		memberSet[m] = true
	}
	anchorSet := map[int64]bool{}
	for _, m := range ids {
		for _, par := range g.parents[m] {
			if memberSet[par] {
				continue
			}
			pn, ok := g.nodes[par]
			if !ok || pn.Kind == db.KindDigest {
				continue
			}
			anchorSet[par] = true
		}
	}
	anchors := make([]int64, 0, len(anchorSet))
	for a := range anchorSet {
		anchors = append(anchors, a)
	}
	sort.Slice(anchors, func(i, j int) bool { return anchors[i] < anchors[j] })
	assert.That(len(anchors) == len(anchorSet), "sorted anchor count must match anchor set")
	return anchors
}

// blockSignature hashes sorted member and anchor IDs with their content versions.
func blockSignature(b block, contentVer map[int64]int) string {
	h := sha256.New()
	for _, m := range b.Members {
		_, err := fmt.Fprintf(h, "m:%d:%d;", m, contentVer[m])
		assert.That(err == nil, "sha256 write cannot fail")
	}
	for _, a := range b.Anchors {
		_, err := fmt.Fprintf(h, "a:%d:%d;", a, contentVer[a])
		assert.That(err == nil, "sha256 write cannot fail")
	}
	sig := hex.EncodeToString(h.Sum(nil))
	assert.That(len(sig) == 64, "block signature must be 64 hex chars")
	return sig
}

type unionFind struct{ parent map[int64]int64 }

func newUnionFind(set map[int64]bool) *unionFind {
	uf := &unionFind{parent: make(map[int64]int64, len(set))}
	for id := range set {
		uf.parent[id] = id
	}
	assert.That(len(uf.parent) == len(set), "union-find size must match input set")
	return uf
}

func (u *unionFind) find(x int64) int64 {
	assert.That(u != nil, "union-find must not be nil")
	for u.parent[x] != x {
		u.parent[x] = u.parent[u.parent[x]]
		x = u.parent[x]
	}
	assert.That(u.parent[x] == x, "root must point to itself")
	return x
}

func (u *unionFind) union(a, b int64) {
	assert.That(u != nil, "union-find must not be nil")
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[ra] = rb
	}
	assert.That(u.find(a) == u.find(b), "unioned nodes must share root")
}

func (u *unionFind) components() map[int64][]int64 {
	assert.That(u != nil, "union-find must not be nil")
	out := map[int64][]int64{}
	for id := range u.parent {
		r := u.find(id)
		out[r] = append(out[r], id)
	}
	assert.That(len(out) <= len(u.parent), "component count cannot exceed nodes")
	return out
}
