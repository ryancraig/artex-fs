package server

import (
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// taskRunSeconds calculates active runtime from saved segment data.
// Segment timestamps are unix seconds; a zero start means no active segment.
func taskRunSeconds(active, segmentStarted, now int64, status string, paused, queued bool) int64 {
	assert.That(now >= 0, "current unix timestamp must be non-negative")
	if active < 0 {
		active = 0
	}
	if status == "running" && !paused && !queued && segmentStarted > 0 && now > segmentStarted {
		total := active + now - segmentStarted
		assert.That(total >= active, "active runtime must not decrease")
		return total
	}
	assert.That(active >= 0, "active runtime must be non-negative")
	return active
}

// finalizeTaskRunSeconds matches the database update for unit tests and callers
// that calculate a segment without a live database.
func finalizeTaskRunSeconds(active, segmentStarted, now int64) (totalActive, nextSegmentStart int64) {
	assert.That(now >= 0, "current unix timestamp must be non-negative")
	if active < 0 {
		active = 0
	}
	if segmentStarted > 0 && now > segmentStarted {
		active += now - segmentStarted
	}
	assert.That(active >= 0, "total active runtime must be non-negative")
	return active, 0
}

// noResultRemaining excludes pauses, queue time, and closed schedule windows
// with the same active run segments as the task runtime display.
func noResultRemaining(seconds int, state taskLifecycleState, now int64) time.Duration {
	assert.That(now >= 0, "current unix timestamp must be non-negative")
	runtime := taskRunSeconds(state.ActiveRunSeconds, state.RunSegmentStartedAt, now, state.Status, state.Paused, state.Queued)
	elapsed := max(int64(0), runtime-state.NoResultBaseSeconds)
	remaining := max(int64(0), int64(seconds)-elapsed)
	assert.That(remaining >= 0, "remaining seconds must be non-negative")
	return time.Duration(remaining) * time.Second
}
