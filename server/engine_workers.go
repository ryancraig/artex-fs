package server

import (
	"context"
	"log"
	"sync"

	"github.com/infrashift/lantern/internal/assert"
)

// taskWorkerPool owns the wanted plan and all live loops.
// A slot name is not used again until its previous loop has finished its work.
type taskWorkerPool struct {
	mu      sync.Mutex
	runtime *taskRuntime
	task    *Task
	loops   map[string]*workerSlotRuntime
	desired map[string]WorkerSlot
}

type workerSlotRuntime struct {
	pool    *taskWorkerPool
	slot    WorkerSlot
	idleCtx context.Context
	retire  context.CancelFunc // stops idle waits and does not cancel Execute
}

func (e *Engine) desiredWorkerSlots(t *Task) []WorkerSlot {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	slots, err := workerSlotsForTask(t, e.m.WorkerPools(), e.m.Workers())
	if err != nil {
		log.Printf("[engine] task %s worker pool invalid, using legacy workers: %v", t.ID, err)
		fallback, expandErr := ExpandWorkerSlots(nil, workerCountForTask(t, e.m.Workers()))
		if expandErr != nil {
			log.Printf("[engine] task %s fallback worker slots failed: %v", t.ID, expandErr)
			return nil
		}
		slots = fallback
	}
	assert.That(len(slots) == 0 || slots[0].Name != "", "each worker slot must have a name")
	return slots
}

// ReconcileWorkers applies the latest saved settings to a live task.
// Claims and retire calls share the pool lock, so no retired slot takes new work.
func (e *Engine) ReconcileWorkers(t *Task) {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	value, ok := e.workerPools.Load(t.ID)
	if !ok {
		return
	}
	pool, ok := value.(*taskWorkerPool)
	if !ok || pool == nil {
		return
	}
	pool.mu.Lock()
	defer pool.mu.Unlock()
	if pool.runtime.ctx.Err() != nil {
		return
	}
	slots := e.desiredWorkerSlots(t)
	pool.desired = make(map[string]WorkerSlot, len(slots))
	for _, slot := range slots {
		pool.desired[slot.Name] = slot
	}
	for name, loop := range pool.loops {
		if slot, keep := pool.desired[name]; !keep || slot != loop.slot {
			loop.retire()
		}
	}
	for _, slot := range slots {
		if pool.loops[slot.Name] == nil {
			e.startWorkerSlotLocked(pool, slot)
		}
	}
	assert.That(pool.desired != nil, "pool desired map must be non-nil")
}

// ReconcileDefaultWorkers runs after a global workers or pool save.
// Explicit task overrides keep their own count and task-router profiles.
func (e *Engine) ReconcileDefaultWorkers() {
	assert.That(e != nil, "engine must not be nil")
	e.workerPools.Range(func(_, value any) bool {
		pool, ok := value.(*taskWorkerPool)
		if !ok || pool == nil || pool.task == nil {
			return true
		}
		if pool.task.lifecycleSnapshot().WorkerCount == 0 {
			e.ReconcileWorkers(pool.task)
		}
		return true
	})
	assert.That(e != nil, "reconcile default workers completed")
}

// WorkerCounts reports live pool loops and the configured target count.
func (e *Engine) WorkerCounts(t *Task) (actual, target int) {
	assert.That(e != nil && t != nil, "engine and task must not be nil")
	if value, ok := e.workerPools.Load(t.ID); ok {
		if pool, typeOK := value.(*taskWorkerPool); typeOK && pool != nil {
			pool.mu.Lock()
			defer pool.mu.Unlock()
			actual, target = len(pool.loops), len(pool.desired)
			assert.That(actual >= 0 && target >= 0, "worker counts must be non-negative")
			return actual, target
		}
	}
	target = len(e.desiredWorkerSlots(t))
	assert.That(target >= 0, "target worker count must be non-negative")
	return 0, target
}

func (e *Engine) registerWorkerSlotLocked(pool *taskWorkerPool, slot WorkerSlot) *workerSlotRuntime {
	assert.That(e != nil && pool != nil, "engine and pool must not be nil")
	idleCtx, retire := context.WithCancel(pool.runtime.ctx)
	loop := &workerSlotRuntime{pool: pool, slot: slot, idleCtx: idleCtx, retire: retire}
	pool.loops[slot.Name] = loop
	plan := make(map[string]int64)
	if old, ok := e.slotPlans.Load(pool.task.ID); ok {
		if oldPlan, typeOK := old.(map[string]int64); typeOK {
			for name, profile := range oldPlan {
				plan[name] = profile
			}
		}
	}
	plan[slot.Name] = slot.ProfileID
	e.slotPlans.Store(pool.task.ID, plan)
	assert.That(pool.loops[slot.Name] == loop, "registered loop must match slot entry")
	return loop
}

// startWorkerSlotLocked registers a worker slot and starts its lifecycle goroutine.
// Caller holds deleteMu.RLock and pool.mu.
func (e *Engine) startWorkerSlotLocked(pool *taskWorkerPool, slot WorkerSlot) {
	assert.That(e != nil && pool != nil, "engine and pool must not be nil")
	loop := e.registerWorkerSlotLocked(pool, slot)
	pool.runtime.wg.Add(1)
	assert.That(loop != nil, "worker slot runtime must not be nil")
	runTaskRoutine(pool.runtime, func(ctx context.Context) {
		e.runWorkerSlotLifecycle(ctx, loop)
	})
}

func (e *Engine) runWorkerSlotLifecycle(ctx context.Context, loop *workerSlotRuntime) {
	assert.That(e != nil && loop != nil, "engine and worker loop must not be nil")
	for loop != nil {
		e.workerLoop(ctx, loop.pool.task, loop.slot, loop)
		loop = e.finishOrReplaceWorkerSlot(loop)
	}
	assert.That(loop == nil, "worker slot lifecycle exited with active loop")
}

func (e *Engine) finishOrReplaceWorkerSlot(loop *workerSlotRuntime) *workerSlotRuntime {
	assert.That(e != nil && loop != nil, "engine and worker loop must not be nil")
	loop.retire()
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	pool := loop.pool
	pool.mu.Lock()
	defer pool.mu.Unlock()
	delete(pool.loops, loop.slot.Name)
	e.slotState.Delete(pool.task.ID + "/" + loop.slot.Name)
	if !e.IsDeleting(pool.task.ID) && pool.runtime.ctx.Err() == nil {
		if slot, needed := pool.desired[loop.slot.Name]; needed {
			next := e.registerWorkerSlotLocked(pool, slot)
			assert.That(next != nil, "replacement worker slot must not be nil")
			return next
		}
	}
	assert.That(pool.loops[loop.slot.Name] == nil, "retired slot must be removed from loops")
	return nil
}
