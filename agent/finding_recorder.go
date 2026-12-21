package agent

import (
	"context"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// FindingRecorder persists a finding and its traffic references atomically.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// SetFindingRecorder attaches a finding recorder to the tool set.
func (t *ToolSet) SetFindingRecorder(r FindingRecorder) {
	assert.That(t != nil, "tool set must not be nil")
	t.findingRecorder = r
	assert.That(t.findingRecorder == r, "finding recorder assignment mismatch")
}

// SetFindingRecorder attaches a finding recorder to the worker.
func (w *Worker) SetFindingRecorder(r FindingRecorder) {
	assert.That(w != nil, "worker must not be nil")
	w.findingRecorder = r
	assert.That(w.findingRecorder == r, "finding recorder assignment mismatch")
}

// SetFindingRecorder attaches a finding recorder to the planner.
func (p *Planner) SetFindingRecorder(r FindingRecorder) {
	assert.That(p != nil, "planner must not be nil")
	p.findingRecorder = r
	assert.That(p.findingRecorder == r, "finding recorder assignment mismatch")
}

// SetFindingRecorder attaches a finding recorder to the main agent.
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) {
	assert.That(m != nil, "main agent must not be nil")
	m.findingRecorder = r
	assert.That(m.findingRecorder == r, "finding recorder assignment mismatch")
}
