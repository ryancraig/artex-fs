package agent

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// RequestLimiter counts HTTP attempts in one-second and one-minute windows.
// Keep one instance outside provider caches so provider rebuilds preserve quota state.
type RequestLimiter struct {
	mu      sync.Mutex
	windows [2]requestWindow
	sent    []time.Time
	changed chan struct{}
}

type requestWindow struct {
	period time.Duration
	limit  float64
}

func (l *RequestLimiter) configure(perSecond, perMinute float64) error {
	assert.That(l != nil, "request limiter must not be nil")
	var windows [2]requestWindow
	for i, rate := range [2]float64{perSecond, perMinute} {
		if math.IsNaN(rate) || math.IsInf(rate, 0) {
			return fmt.Errorf("LLM request rate must be finite")
		}
		if rate <= 0 {
			continue
		}
		period := [2]time.Duration{time.Second, time.Minute}[i]
		limit := math.Floor(rate)
		if rate < 1 {
			d := math.Ceil(float64(period) / rate)
			if d >= float64(math.MaxInt64) {
				return fmt.Errorf("LLM request rate is too small")
			}
			period, limit = time.Duration(d), 1
		}
		windows[i] = requestWindow{period: period, limit: limit}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.windows = windows
	if l.changed != nil {
		close(l.changed)
	}
	l.changed = make(chan struct{})
	assert.That(l.changed != nil, "limiter notification channel must be initialized")
	return nil
}

// wait blocks until both time windows permit one request or ctx ends.
func (l *RequestLimiter) wait(ctx context.Context) error {
	assert.That(ctx != nil, "context must not be nil")
	if l == nil {
		return ctx.Err()
	}
	for ctx.Err() == nil {
		delay, changed, err := l.acquireOrDelay(ctx)
		if err != nil {
			return err
		}
		if delay <= 0 {
			assert.That(delay <= 0, "acquired slot must have non-positive delay")
			return nil
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-changed:
			timer.Stop()
		case <-timer.C:
		}
	}
	return ctx.Err()
}

func (l *RequestLimiter) acquireOrDelay(ctx context.Context) (time.Duration, <-chan struct{}, error) {
	assert.That(l != nil && ctx != nil, "limiter and context required")
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, nil, err
	}
	now := time.Now()
	l.pruneSentLocked(now)
	delay := l.requiredDelayLocked(now)
	if delay <= 0 {
		l.sent = append(l.sent, now)
		assert.That(len(l.sent) > 0, "recorded timestamp must append to sent slice")
		return 0, nil, nil
	}
	return delay, l.changed, nil
}

func (l *RequestLimiter) pruneSentLocked(now time.Time) {
	retention := time.Minute
	for _, w := range l.windows {
		if w.period > retention {
			retention = w.period
		}
	}
	first := 0
	// Keep the latest timestamp so a future switch to a fractional rate stays spaced.
	for first+1 < len(l.sent) && !l.sent[first].After(now.Add(-retention)) {
		first++
	}
	l.sent = l.sent[first:]
	assert.That(retention >= time.Minute, "retention window must be at least one minute")
	assert.That(first >= 0, "prune start index must be non-negative")
}

func (l *RequestLimiter) requiredDelayLocked(now time.Time) time.Duration {
	var delay time.Duration
	for _, w := range l.windows {
		if w.limit == 0 {
			continue
		}
		start := len(l.sent)
		for start > 0 && l.sent[start-1].After(now.Add(-w.period)) {
			start--
		}
		count := len(l.sent) - start
		if float64(count) >= w.limit {
			d := l.sent[len(l.sent)-int(w.limit)].Add(w.period).Sub(now)
			if d > delay {
				delay = d
			}
		}
	}
	assert.That(delay >= 0, "required limiter delay must be non-negative")
	return delay
}

type rateLimitedTransport struct {
	base    http.RoundTripper
	limiter *RequestLimiter
}

func (t rateLimitedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	assert.That(t.base != nil && req != nil, "base transport and request required")
	if err := t.limiter.wait(req.Context()); err != nil {
		return nil, err
	}
	return t.base.RoundTrip(req)
}
