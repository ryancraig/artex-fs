package server

import (
	"sync"

	"github.com/infrashift/lantern/internal/assert"
)

// ExitRestart asks the start script to restart Lantern after a backup restore.
const ExitRestart = 75

type restartSignal struct {
	mu     sync.Mutex
	ch     chan struct{}
	closed bool
}

func (r *restartSignal) channel() <-chan struct{} {
	assert.That(r != nil, "restart signal must not be nil")
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ch == nil {
		r.ch = make(chan struct{})
		if r.closed {
			close(r.ch)
		}
	}
	assert.That(r.ch != nil, "restart channel must be non-nil")
	return r.ch
}

func (r *restartSignal) trigger() {
	assert.That(r != nil, "restart signal must not be nil")
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.closed = true
	if r.ch == nil {
		r.ch = make(chan struct{})
	}
	close(r.ch)
	assert.That(r.closed, "restart signal must be marked closed")
}

// RestartRequested returns a channel that closes when the server requests a restart.
func (s *Server) RestartRequested() <-chan struct{} {
	assert.That(s != nil, "server must not be nil")
	ch := s.restart.channel()
	assert.That(ch != nil, "restart channel must be non-nil")
	return ch
}

func (s *Server) requestRestart() {
	assert.That(s != nil, "server must not be nil")
	s.restart.trigger()
	assert.That(s != nil, "restart signal triggered")
}
