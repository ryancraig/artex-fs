package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Compactor runs background cold-node compaction across explorations.
type Compactor struct {
	prov     llm.Provider
	model    string
	params   coldParams
	n, m     int
	cooldown time.Duration
	maxDur   time.Duration

	mu      sync.Mutex
	running map[int64]bool
	lastRun map[int64]time.Time
}

// NewCompactor builds a compactor that uses prov and model to summarize cold blocks.
func NewCompactor(prov llm.Provider, model string) *Compactor {
	c := &Compactor{
		prov:     prov,
		model:    model,
		params:   defaultColdParams(),
		n:        20,
		m:        8,
		cooldown: 60 * time.Second,
		maxDur:   5 * time.Minute,
		running:  map[int64]bool{},
		lastRun:  map[int64]time.Time{},
	}
	assert.That(c.n > 0, "minor compaction threshold must be positive")
	assert.That(c.m > 0, "major compaction threshold must be positive")
	assert.That(c.running != nil, "running map must be initialized")
	assert.That(c.lastRun != nil, "lastRun map must be initialized")
	return c
}

// OnPlannerRound updates cold stamps synchronously and starts background compaction
// when uncompressed cold nodes or active digests pass thresholds.
func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil {
		return
	}
	assert.That(ctx != nil, "context must not be nil")
	_, uncompressed, activeDigests, err := c.maintain(ts)
	if err != nil {
		log.Printf("[compaction] maintain exp=%d: %v", ts.ID(), err)
		return
	}
	needMinor := uncompressed >= c.n
	needMajor := activeDigests >= c.m
	if !needMinor && !needMajor {
		return
	}
	if !c.tryStart(ts.ID()) {
		return
	}
	go func() {
		defer c.finish(ts.ID())
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.maxDur)
		defer cancel()
		// Attach a stable session ID so gateways and llmrec attribute compactor requests.
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		if needMajor {
			c.major(bg, ts)
		} else {
			c.minor(bg, ts)
		}
	}()
	assert.That(needMinor || needMajor, "background compaction runs only when threshold met")
}

func (c *Compactor) maintain(ts *db.ExplorationStore) (round int64, uncompressed, activeDigests int, err error) {
	assert.That(c != nil, "compactor must not be nil")
	assert.That(ts != nil, "exploration store must not be nil")
	round, err = ts.BumpRound()
	if err != nil {
		return
	}
	g, _, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	hot := g.hotSet()
	structCold := g.structuralCold(hot)
	ops := computeStampOps(structCold, stamps, round)
	if err = ts.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return
	}
	applyStampsInPlace(stamps, ops)
	elig := g.eligibleCold(structCold, stamps, round, c.params)
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed++
		}
	}
	ad, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	activeDigests = len(ad)
	assert.That(uncompressed >= 0, "uncompressed node count must be non-negative")
	assert.That(activeDigests >= 0, "active digest count must be non-negative")
	return
}

func (c *Compactor) minor(ctx context.Context, ts *db.ExplorationStore) {
	assert.That(c != nil, "compactor must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(ts != nil, "exploration store must not be nil")
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	uncompressed := map[int64]bool{}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed[id] = true
		}
	}
	blocks := g.group(uncompressed, c.params)
	if len(blocks) == 0 {
		return
	}
	for _, b := range blocks {
		c.foldBlock(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, nil))
	}
	if ad, e := ts.ActiveDigests(); e == nil && len(ad) >= c.m {
		c.major(ctx, ts)
	}
}

func (c *Compactor) major(ctx context.Context, ts *db.ExplorationStore) {
	assert.That(c != nil, "compactor must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	assert.That(ts != nil, "exploration store must not be nil")
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	active, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	elig := g.eligibleCold(g.structuralCold(g.hotSet()), stamps, round, c.params)
	blocks := g.group(elig, c.params)
	stale, toCreate := diffActiveDigests(active, blocks, cvers)
	if err := ts.SupersedeDigests(stale); err != nil {
		log.Printf("[compaction] supersede exp=%d: %v", ts.ID(), err)
	}
	for _, b := range toCreate {
		c.foldBlock(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, active))
	}
}

func diffActiveDigests(active []*db.Node, blocks []block, cvers map[int64]int) (stale []int64, toCreate []block) {
	bySig := map[string]*db.Node{}
	for _, d := range active {
		sig := digestSignature(d)
		bySig[sig] = d
	}
	desired := map[string]bool{}
	for _, b := range blocks {
		sig := blockSignature(b, cvers)
		desired[sig] = true
		if _, ok := bySig[sig]; ok {
			continue
		}
		toCreate = append(toCreate, b)
	}
	for _, d := range active {
		sig := digestSignature(d)
		if !desired[sig] {
			stale = append(stale, d.ID)
		}
	}
	assert.That(len(stale) <= len(active), "stale digest count cannot exceed active count")
	assert.That(len(toCreate) <= len(blocks), "new block count cannot exceed total blocks")
	return stale, toCreate
}

func (c *Compactor) foldBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) {
	assert.That(c != nil, "compactor must not be nil")
	assert.That(ts != nil, "exploration store must not be nil")
	assert.That(g != nil, "cold graph must not be nil")
	body, err := c.compress(ctx, g, b, nodeByID)
	if err != nil {
		log.Printf("[compaction] compress exp=%d block=%v: %v", ts.ID(), b.Members, err)
		return
	}
	fresh, _, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	freshHot := fresh.hotSet()
	members := make([]int64, 0, len(b.Members))
	for _, mID := range b.Members {
		if !freshHot[mID] {
			members = append(members, mID)
		}
	}
	if len(members) < c.params.K {
		return
	}
	final := block{Members: members, Anchors: b.Anchors}
	payload := digestPayload(body, final, nodeByID, generation, blockSignature(final, cvers))
	if _, err := ts.AddDigest(payload, members); err != nil {
		log.Printf("[compaction] add digest exp=%d: %v", ts.ID(), err)
	}
	assert.That(len(members) >= c.params.K, "folded digest must meet minimum block size")
}

func (c *Compactor) generationFor(b block, active []*db.Node) int {
	assert.That(c != nil, "compactor must not be nil")
	if len(active) == 0 {
		return 1
	}
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	best := 0
	for _, d := range active {
		gen := digestGeneration(d)
		for _, m := range digestMemberIDs(d) {
			if memberSet[m] {
				if gen > best {
					best = gen
				}
				break
			}
		}
	}
	out := best + 1
	assert.That(out >= 1, "digest generation must be at least one")
	return out
}

func (c *Compactor) tryStart(expID int64) bool {
	assert.That(c != nil, "compactor must not be nil")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldown {
		return false
	}
	c.running[expID] = true
	assert.That(c.running[expID], "started exploration must be marked running")
	return true
}

func (c *Compactor) finish(expID int64) {
	assert.That(c != nil, "compactor must not be nil")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running[expID] = false
	c.lastRun[expID] = time.Now()
	assert.That(!c.running[expID], "finished exploration must clear running flag")
}

func loadColdGraph(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	assert.That(ts != nil, "exploration store must not be nil")
	const allRows = 1 << 30
	nodes, err := ts.Nodes(allRows)
	if err != nil {
		return nil, nil, err
	}
	edges, err := ts.Edges(allRows)
	if err != nil {
		return nil, nil, err
	}
	cgNodes := make([]cgNode, 0, len(nodes))
	byID := make(map[int64]*db.Node, len(nodes))
	for _, n := range nodes {
		cgNodes = append(cgNodes, cgNode{ID: n.ID, Kind: n.Kind, State: n.State})
		byID[n.ID] = n
	}
	cgEdges := make([]cgEdge, 0, len(edges))
	for _, e := range edges {
		cgEdges = append(cgEdges, cgEdge{From: e.From, Rel: e.Rel, To: e.To})
	}
	g := newColdGraph(cgNodes, cgEdges)
	assert.That(g != nil, "loaded cold graph must not be nil")
	assert.That(len(byID) == len(nodes), "loaded cold graph must index all nodes")
	return g, byID, nil
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	assert.That(len(out) == len(ops), "converted stamp ops length mismatch")
	return out
}

func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	assert.That(stamps != nil, "stamp map must not be nil")
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
	assert.That(stamps != nil, "stamp map remained non-nil")
}

func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	assert.That(body != "", "digest body must not be empty")
	assert.That(generation >= 1, "digest generation must be positive")
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	out := map[string]any{
		"body":       body,
		"member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors,
		"generation": generation,
		"signature":  signature,
	}
	assert.That(len(facts)+len(intents) == len(b.Members), "member split must account for all members")
	return out
}

func digestSignature(n *db.Node) string {
	sig, gen := digestSigGen(n)
	assert.That(gen >= 0, "digest generation must be non-negative")
	assert.That(n != nil || sig == "", "nil digest node has empty signature")
	return sig
}

func digestGeneration(n *db.Node) int {
	sig, gen := digestSigGen(n)
	assert.That(n != nil || sig == "", "nil digest node has empty signature")
	assert.That(gen >= 0, "digest generation must be non-negative")
	return gen
}

func digestSigGen(n *db.Node) (sig string, gen int) {
	if n == nil {
		return "", 0
	}
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return "", 0
	}
	assert.That(p.Generation >= 0, "parsed digest generation must be non-negative")
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	if n == nil {
		return nil
	}
	var p struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return nil
	}
	out := append(append([]int64{}, p.MemberIDs.Facts...), p.MemberIDs.Intents...)
	assert.That(len(out) == len(p.MemberIDs.Facts)+len(p.MemberIDs.Intents), "member IDs count mismatch")
	return out
}

func nodeSummary(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
		if t, ok := p["text"].(string); ok {
			return t
		}
	}
	return ""
}

func nodeConfidence(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok {
			return c
		}
	}
	return ""
}

func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	assert.That(g != nil, "cold graph must not be nil")
	assert.That(len(b.Members) > 0, "compression block must not be empty")
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	var sb strings.Builder
	writeCompressionMembers(&sb, b.Members, nodeByID)
	writeCompressionEdges(&sb, g, b.Members, memberSet)
	writeCompressionAnchors(&sb, b.Anchors, nodeByID)
	out := sb.String()
	assert.That(out != "", "compression prompt input must not be empty")
	return out
}

func writeCompressionMembers(sb *strings.Builder, members []int64, nodeByID map[int64]*db.Node) {
	assert.That(sb != nil, "builder must not be nil")
	sb.WriteString("[Member nodes (to be compressed)]:\n")
	for _, m := range members {
		n := nodeByID[m]
		kind := "fact"
		if n != nil && n.Kind == db.KindIntent {
			kind = "intent"
		}
		state := ""
		if n != nil {
			state = n.State
		}
		fmt.Fprintf(sb, "- #%d [%s/%s] %s", m, kind, state, nodeSummary(n))
		if conf := nodeConfidence(n); conf != "" {
			fmt.Fprintf(sb, " (confidence=%s)", conf)
		}
		sb.WriteByte('\n')
	}
}

func writeCompressionEdges(sb *strings.Builder, g *coldGraph, members []int64, memberSet map[int64]bool) {
	assert.That(sb != nil, "builder must not be nil")
	assert.That(g != nil, "cold graph must not be nil")
	var edgeLines []string
	for _, m := range members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d yields/derives→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) == 0 {
		return
	}
	sb.WriteString("\n[Lineage edges among members (parent→child)]:\n")
	sort.Strings(edgeLines)
	sb.WriteString(strings.Join(edgeLines, "\n"))
	sb.WriteByte('\n')
}

func writeCompressionAnchors(sb *strings.Builder, anchors []int64, nodeByID map[int64]*db.Node) {
	assert.That(sb != nil, "builder must not be nil")
	if len(anchors) == 0 {
		return
	}
	sb.WriteString("\n[Common parent / context anchor (not members; only used to understand which intent these results were explored from)]:\n")
	for _, a := range anchors {
		n := nodeByID[a]
		state := ""
		if n != nil {
			state = n.State
		}
		fmt.Fprintf(sb, "- #%d [%s] %s\n", a, state, nodeSummary(n))
	}
}

func (c *Compactor) compress(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node) (string, error) {
	assert.That(c != nil, "compactor must not be nil")
	assert.That(c.prov != nil, "compactor provider must not be nil")
	assert.That(ctx != nil, "context must not be nil")
	req := llm.CompletionRequest{
		System:    []string{compressionSystemPrompt},
		Messages:  []llm.Message{llm.UserText(buildCompressionInput(g, b, nodeByID))},
		MaxTokens: 1500,
		Thinking:  "disabled",
	}
	msg, _, _, err := c.prov.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	body := strings.TrimSpace(msg.Text())
	if body == "" {
		return "", fmt.Errorf("empty body from model")
	}
	assert.That(body != "", "compressed digest body must not be empty")
	return body, nil
}

const compressionSystemPrompt = `You are compressing a group of [mutually related] exploration nodes into one synthesized conclusion (the body), so that the Planner can quickly grasp "what has already been established in this area".

The input is a connected sub-graph:
- Nodes: each one is the summary (one sentence) of an intent or a fact, with its id, type (intent/fact), state and confidence (if any).
- Relations: the lineage edges between nodes (A is derived from B / A yields B), showing how they chain together.
- If the nodes have no direct lineage edge between them but belong to the same upstream intent (that upstream intent is given separately as "common parent #p"), synthesize them as "what this intent (#p) found" — the common parent is only a context anchor, not a member to be compressed.

From this, write one body:
1. Synthesize, do not enumerate: follow the relations to string the causality together (which fact gave rise to which intent, which intent yielded which conclusion) and tell it as "what this area of exploration concluded"; do not copy out every summary.
2. Keep the distinctions: state conclusions that differ from one another separately; do not blend them into one vague sentence.
3. Keep the evidence strength: mark conclusions that carry a confidence as observed / inferred; for inferred negative/doubtful conclusions, point out that they are only inferences and can be re-checked — do not write them as final verdicts.
4. Include the ids: after each conclusion, note the source node ids (e.g. "… (#12,#28)") so that the Planner can restore the original nodes by id.
5. State things positively and write only what is in the input: do not fill gaps from imagination, and do not introduce judgments that are not in the input.
6. Length adapts to the content: short when there are few conclusions, long enough when there are many distinct ones — but overall significantly shorter than the sum of all the input summaries.

Output only the body text itself.`
