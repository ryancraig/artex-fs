package server

import (
	"log"

	"github.com/infrashift/lantern/agent"
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// SetTierWorkerResolver sets the function that returns the worker for an intent tier.
func (e *Engine) SetTierWorkerResolver(fn func(t *Task, tier string) (*agent.Worker, error)) { // semscope: allow(NASA-P10-09) the server gives this callback because the engine cannot import the server
	assert.That(e != nil, "engine must not be nil")
	e.tierWorker = fn
}

// workerForTier returns the worker that runs intent. An intent with a tier
// that the model routing maps to an LLM profile runs on that profile. Any
// other intent runs on fallback, the worker of its slot.
func (e *Engine) workerForTier(t *Task, intent *db.Node, fallback *agent.Worker) *agent.Worker {
	assert.That(t != nil && intent != nil, "task and intent must not be nil")
	tier := agent.IntentTier(intent)
	if tier == "" || e.tierWorker == nil {
		return fallback
	}
	w, err := e.tierWorker(t, tier)
	if err != nil {
		log.Printf("[tier] task %s intent #%d (%s) runs on the slot's model: %v", t.ID, intent.ID, tier, err)
		return fallback
	}
	if w == nil {
		return fallback
	}
	return w
}
