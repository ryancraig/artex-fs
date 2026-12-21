package server

import (
	"sync"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Broadcaster is a per-task in-process pub/sub for live activity events.
// The engine publishes each activity here, and SSE handlers subscribe per task.
type Broadcaster struct {
	mu   sync.Mutex
	subs map[string]map[chan db.Activity]struct{} // task id -> set of subscriber channels
}

// BroadcastSubscription holds a live activity stream for one task.
type BroadcastSubscription struct {
	Events <-chan db.Activity
	b      *Broadcaster
	task   string
	ch     chan db.Activity
	once   sync.Once
}

// Close closes the event channel and removes it from the broadcaster.
func (sub *BroadcastSubscription) Close() {
	assert.That(sub != nil, "subscription must not be nil")
	sub.once.Do(func() {
		sub.b.mu.Lock()
		if m := sub.b.subs[sub.task]; m != nil {
			delete(m, sub.ch)
			if len(m) == 0 {
				delete(sub.b.subs, sub.task)
			}
		}
		sub.b.mu.Unlock()
		close(sub.ch)
	})
	assert.That(sub.b != nil, "broadcaster reference must stay valid")
}

// NewBroadcaster creates an empty activity broadcaster.
func NewBroadcaster() *Broadcaster {
	b := &Broadcaster{subs: map[string]map[chan db.Activity]struct{}{}}
	assert.That(b.subs != nil, "subscriber map must be non-nil")
	assert.That(b != nil, "broadcaster must be non-nil")
	return b
}

// Subscribe returns a buffered event stream for a task.
// Callers must call Close to release the channel.
func (b *Broadcaster) Subscribe(task string) *BroadcastSubscription {
	assert.That(b != nil, "broadcaster must not be nil")
	ch := make(chan db.Activity, 256)
	b.mu.Lock()
	if b.subs[task] == nil {
		b.subs[task] = map[chan db.Activity]struct{}{}
	}
	b.subs[task][ch] = struct{}{}
	b.mu.Unlock()
	sub := &BroadcastSubscription{Events: ch, b: b, task: task, ch: ch}
	assert.That(sub.Events != nil, "subscription channel must be non-nil")
	return sub
}

// Publish sends an activity event to all subscribers of a task without blocking.
// If a subscriber buffer is full, Publish drops the event so the engine does not stall.
func (b *Broadcaster) Publish(task string, a db.Activity) {
	assert.That(b != nil, "broadcaster must not be nil")
	b.mu.Lock()
	defer b.mu.Unlock()
	assert.That(b.subs != nil, "subscriber map must be non-nil")
	for ch := range b.subs[task] {
		select {
		case ch <- a:
		default:
		}
	}
}
