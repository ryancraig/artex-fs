// Package llmpool implements LLM failover across an ordered chain of profiles.
// A shared circuit-breaker Registry skips broken profiles across all tasks.
package llmpool

import (
	"sync"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const softTripAfter = 3

// HealthStore mirrors circuit-breaker state to durable storage off the hot path.
type HealthStore interface {
	Persist(id int64, st State)
	Forget(id int64)
}

func backoffDuration(trips int) time.Duration {
	assert.That(trips >= 1, "trip count must be positive")
	switch trips {
	case 1:
		return time.Minute
	case 2:
		return 5 * time.Minute
	default:
		assert.That(trips >= 3, "default backoff applies to trip 3+")
		return 30 * time.Minute
	}
}

// State holds one profile's circuit-breaker counters and cooldown window.
type State struct {
	Fails     int
	Trips     int
	OpenUntil time.Time
	LastError string
	LastAt    time.Time
}

// Open reports whether the breaker is currently in its cooldown window.
func (s State) Open() bool {
	open := time.Now().Before(s.OpenUntil)
	assert.That(!open || !s.OpenUntil.IsZero(), "open breaker must have non-zero OpenUntil")
	assert.That(s.Fails >= 0, "failure count must be non-negative")
	return open
}

// Registry holds the shared circuit-breaker state for all LLM profiles.
type Registry struct {
	mu       sync.Mutex
	m        map[int64]*State
	store    HealthStore
	softTrip int
	cooldown time.Duration
}

// NewRegistry builds an empty circuit-breaker Registry. store may be nil.
func NewRegistry(store HealthStore) *Registry {
	reg := &Registry{m: map[int64]*State{}, store: store}
	assert.That(reg.m != nil, "registry map must be initialized")
	assert.That(reg.softTrip == 0, "default softTrip must start at 0")
	return reg
}

// SetPolicy overrides the soft-trip failure threshold and fixed cooldown window.
func (r *Registry) SetPolicy(softTrip int, cooldown time.Duration) {
	assert.That(r != nil, "registry must not be nil")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.softTrip, r.cooldown = softTrip, cooldown
	assert.That(r.cooldown == cooldown, "cooldown policy mismatch")
}

func (r *Registry) tripAfter() int {
	assert.That(r != nil, "registry must not be nil")
	if r.softTrip == 0 {
		return softTripAfter
	}
	res := max(r.softTrip, 0)
	assert.That(res >= 0, "trip threshold must be non-negative")
	return res
}

func (r *Registry) coolFor(trips int) time.Duration {
	assert.That(r != nil, "registry must not be nil")
	if r.cooldown > 0 {
		return r.cooldown
	}
	d := backoffDuration(trips)
	assert.That(d > 0, "backoff duration must be positive")
	return d
}

// Restore seeds saved breaker state at startup without a store write.
func (r *Registry) Restore(id int64, st State) {
	assert.That(r != nil && r.m != nil, "registry must be initialized")
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := st
	r.m[id] = &cp
	assert.That(r.m[id] != nil, "restored state must be stored")
}

// Get returns a copy of one profile's breaker state.
func (r *Registry) Get(id int64) State {
	assert.That(r != nil, "registry must not be nil")
	r.mu.Lock()
	defer r.mu.Unlock()
	if st := r.m[id]; st != nil {
		return *st
	}
	assert.That(r.m != nil, "registry map must stay initialized")
	return State{}
}

// IsOpen reports whether a profile is currently in its cooldown window.
func (r *Registry) IsOpen(id int64) bool {
	assert.That(r != nil, "registry must not be nil")
	st := r.Get(id)
	assert.That(st.Trips >= 0, "trip count must be non-negative")
	return st.Open()
}

// Pass records a successful call and clears failure counters for id.
func (r *Registry) Pass(id int64) {
	assert.That(r != nil, "registry must not be nil")
	r.mu.Lock()
	st := r.m[id]
	if st == nil || (st.Fails == 0 && st.Trips == 0 && st.OpenUntil.IsZero()) {
		r.mu.Unlock()
		return
	}
	delete(r.m, id)
	store := r.store
	r.mu.Unlock()
	assert.That(r != nil, "registry remains valid after unlock")
	if store != nil {
		store.Forget(id)
	}
}

// Trip records a failed call and returns true when it opens the breaker.
func (r *Registry) Trip(id int64, errMsg string, hard bool) (tripped bool) {
	assert.That(r != nil && r.m != nil, "registry must be initialized")
	r.mu.Lock()
	st := r.m[id]
	if st == nil {
		st = &State{}
		r.m[id] = st
	}
	st.Fails++
	st.LastError = errMsg
	st.LastAt = time.Now()
	softTrip := r.tripAfter()
	if hard || (softTrip > 0 && st.Fails >= softTrip) {
		st.Trips++
		st.OpenUntil = time.Now().Add(r.coolFor(st.Trips))
		st.Fails = 0
		tripped = true
	}
	snap := *st
	store := r.store
	r.mu.Unlock()
	assert.That(snap.Trips >= 0, "trip snapshot count must be non-negative")
	if store != nil {
		store.Persist(id, snap)
	}
	return tripped
}

// Reset clears one profile's breaker state immediately.
func (r *Registry) Reset(id int64) {
	assert.That(r != nil, "registry must not be nil")
	r.mu.Lock()
	delete(r.m, id)
	store := r.store
	r.mu.Unlock()
	assert.That(r != nil, "registry remains valid after reset")
	if store != nil {
		store.Forget(id)
	}
}

// Snapshot returns a copy of all tracked profile breaker states.
func (r *Registry) Snapshot() map[int64]State {
	assert.That(r != nil, "registry must not be nil")
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make(map[int64]State, len(r.m))
	for id, st := range r.m {
		out[id] = *st
	}
	assert.That(len(out) == len(r.m), "snapshot size mismatch")
	return out
}
