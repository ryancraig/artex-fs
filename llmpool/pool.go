package llmpool

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/norma/llm"

	"github.com/infrashift/lantern/internal/assert"
)

const (
	// RankActive marks the chain head so it outranks every user-set priority.
	RankActive     = int(^uint(0)>>1) - 1
	maxContentWalk = 65536
	maxTrimErrLen  = 300
)

var (
	// ErrExhausted reports that every member of the failover chain failed.
	ErrExhausted = errors.New("LLM failover: all profiles are unavailable") // semscope: allow(NASA-P10-06) exported sentinel error
	statusRe     = regexp.MustCompile(`status (\d{3})`)                     // semscope: allow(NASA-P10-06) compiled regexp constant
)

// Member is one LLM profile in the failover chain.
type Member struct {
	ID           int64
	Name         string
	Model        string
	Format       string
	Priority     int
	Active       bool
	Rank         int
	WindowTokens int
	Prov         llm.Provider
}

// Pool fails over across an ordered chain of LLM providers.
type Pool struct {
	members []*Member
	health  *Registry
	rr      atomic.Uint64
}

// New builds a Pool over members, or returns nil when members is empty.
func New(members []*Member, health *Registry) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil)
	}
	assert.That(health != nil, "pool health registry must not be nil")
	assert.That(len(members) > 0, "pool members must not be empty")
	return &Pool{members: members, health: health}
}

// Members returns the ordered chain of members.
func (p *Pool) Members() []*Member {
	assert.That(p != nil, "pool must not be nil")
	assert.That(len(p.members) > 0, "pool must have at least one member")
	return p.members
}

// Head returns the first member in the chain.
func (p *Pool) Head() *Member {
	assert.That(p != nil && len(p.members) > 0, "pool must have a head member")
	assert.That(p.members[0] != nil, "pool head must not be nil")
	return p.members[0]
}

// Stream runs a streaming LLM call and fails over before any event reaches the caller.
func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	assert.That(p != nil && ctx != nil, "pool and context must not be nil")
	order := p.order(req)
	assert.That(len(order) > 0, "failover order must not be empty")
	return func(yield func(llm.StreamEvent, error) bool) { // semscope: allow(NASA-P10-09) iter.Seq2 yield required by llm.Provider
		var lastErr error
		for i, m := range order {
			stop, failed := p.streamMember(ctx, req, m, yield)
			if stop {
				return
			}
			lastErr = failed
			p.recordFailure(m, order, i, failed)
		}
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] failover chain exhausted (all %d profiles failed), last error: %s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, fmt.Errorf("%w: %w", ErrExhausted, lastErr))
	}
}

func (p *Pool) streamMember(ctx context.Context, req llm.CompletionRequest, m *Member, yield func(llm.StreamEvent, error) bool) (stop bool, failed error) { // semscope: allow(NASA-P10-09) iter.Seq2 yield helper
	assert.That(p != nil && m != nil && m.Prov != nil, "pool and member provider must not be nil")
	emitted := false
	for ev, err := range m.Prov.Stream(ctx, req) {
		if err != nil && !emitted && shouldFailover(ctx, err) {
			return false, err
		}
		emitted = true
		if !yield(ev, err) || err != nil {
			p.health.Pass(m.ID)
			return true, nil
		}
	}
	p.health.Pass(m.ID)
	assert.That(p.health != nil, "pool health must remain non-nil")
	return true, nil
}

func (p *Pool) recordFailure(m *Member, order []*Member, idx int, failed error) {
	assert.That(p != nil && m != nil && failed != nil, "failure recording inputs must not be nil")
	hard := isHardFailure(failed)
	if p.health.Trip(m.ID, trimErr(failed), hard) {
		log.Printf("[llmpool] profile %q(%s) circuit-broken: %s", m.Name, m.Model, trimErr(failed))
	}
	if idx+1 < len(order) {
		n := order[idx+1]
		log.Printf("[llmpool] LLM failover: %q(%s) → %q(%s), reason: %s",
			m.Name, m.Model, n.Name, n.Model, trimErr(failed))
	}
	assert.That(idx >= 0 && idx < len(order), "member index out of bounds")
}

// Complete runs a non-streaming LLM call with failover across the ordered chain.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	assert.That(p != nil && ctx != nil, "pool and context must not be nil")
	order := p.order(req)
	assert.That(len(order) > 0, "failover order must not be empty")
	var lastErr error
	for i, m := range order {
		msg, sr, usage, err := m.Prov.Complete(ctx, req)
		if err == nil {
			p.health.Pass(m.ID)
			return msg, sr, usage, nil
		}
		if !shouldFailover(ctx, err) {
			p.health.Pass(m.ID)
			return llm.Message{}, "", llm.Usage{}, err
		}
		lastErr = err
		p.recordFailure(m, order, i, err)
	}
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] failover chain exhausted (all %d profiles failed), last error: %s", len(order), trimErr(lastErr))
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("%w: %w", ErrExhausted, lastErr)
}

func (p *Pool) order(req llm.CompletionRequest) []*Member {
	assert.That(p != nil && len(p.members) > 0, "pool must have members")
	est := estimateTokens(req)
	open := make([]*Member, 0, len(p.members))
	for _, m := range p.members {
		if p.health.IsOpen(m.ID) {
			continue
		}
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue
		}
		open = append(open, m)
	}
	if len(open) == 0 {
		return p.members[:1]
	}
	out := rotateGroups(open, p.rr.Add(1)-1)
	assert.That(len(out) == len(open), "rotated group length mismatch")
	return out
}

func rotateGroups(in []*Member, n uint64) []*Member {
	assert.That(len(in) > 0, "rotateGroups input must not be empty")
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			groupLen := uint64(len(g))
			rem := n % groupLen
			off := 0
			for u := uint64(0); u < rem; u++ {
				off++
			}
			for k := range g {
				out = append(out, g[(k+off)%len(g)])
			}
		} else {
			out = append(out, g...)
		}
		i = j
	}
	assert.That(len(out) == len(in), "rotated slice length mismatch")
	return out
}

func statusOf(err error) int {
	assert.That(err != nil, "error must not be nil")
	m := statusRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	code, parseErr := strconv.Atoi(m[1])
	if parseErr != nil {
		return 0
	}
	assert.That(code >= 100 && code <= 999, "parsed HTTP status must be 3 digits")
	return code
}

func shouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	assert.That(ctx != nil, "context must not be nil")
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	code := statusOf(err)
	assert.That(code >= 0, "status code must be non-negative")
	switch {
	case code == 0:
		return true
	case code == 400:
		return false
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 429:
		return true
	case code >= 500:
		return true
	default:
		return false
	}
}

func isHardFailure(err error) bool {
	assert.That(err != nil, "error must not be nil")
	code := statusOf(err)
	assert.That(code >= 0, "status code must be non-negative")
	switch code {
	case 401, 402, 403, 404:
		return true
	default:
		return false
	}
}

func trimErr(err error) string {
	assert.That(err != nil, "error must not be nil")
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if len(s) > maxTrimErrLen {
		s = s[:maxTrimErrLen] + "…"
	}
	assert.That(len(s) <= maxTrimErrLen+len("…"), "trimmed error exceeds cap")
	return s
}

func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, m := range req.Messages {
		n += blocksLen(m.Content)
	}
	for _, t := range req.Tools {
		n += len(t.Name) + len(t.Description) + len(t.InputSchema)*120
	}
	est := n * 2 / 7
	assert.That(n >= 0 && est >= 0, "token estimate must be non-negative")
	assert.That(est <= n, "token estimate cannot exceed char length")
	return est
}

func blocksLen(bs []llm.ContentBlock) int {
	n := 0
	stack := make([][]llm.ContentBlock, 0, 8)
	if len(bs) > 0 {
		stack = append(stack, bs)
	}
	steps := 0
	for len(stack) > 0 && steps < maxContentWalk {
		cur := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for i := 0; i < len(cur) && steps < maxContentWalk; i++ {
			steps++
			b := cur[i]
			n += len(b.Text) + len(b.Thinking) + len(b.Input) + len(b.Name)
			if len(b.Content) > 0 {
				stack = append(stack, b.Content)
			}
		}
	}
	assert.That(n >= 0, "content length must be non-negative")
	assert.That(steps <= maxContentWalk, "content walk steps exceeded cap")
	return n
}
