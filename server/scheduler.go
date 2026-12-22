package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
)

// Scheduler runs the P3 triggers. At each tick it fires the interval triggers
// that are due. It also looks for new findings and new met goals of all tasks,
// and fires the event triggers for them.
//
// Each fire puts a NEW conversation on the trigger queue of the agent
// (StartTriggeredRun). The fires of one agent run one at a time, in FIFO order.
// Different agents still run at the same time. The scheduler saves its state:
// last_fire of each trigger, the finding watermark and the set of fired goals.
// So after a restart, it does not fire an event two times.
// Triggers attach only to CUSTOM agents.
type Scheduler struct {
	s         *Server
	pg        *db.DB
	tick      time.Duration
	startedAt time.Time
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second, startedAt: time.Now()}
}

// Run does a scheduler step at each tick until ctx stops. The server New
// starts it one time.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency(ctx) // concurrency limit: start queued tasks as soon as a slot frees up
			sc.step(ctx)
		}
	}
}

// init sets the watermarks on the first run. So the old findings and goals
// do not all fire at the same time. Only events that come AFTER the first
// start of the scheduler count.
func (sc *Scheduler) init() {
	if sc.mustState(schedKeyLastFinding) == "" {
		evs, err := sc.pg.NewFindingsSince(0)
		sc.seedWatermark(schedKeyLastFinding, evs, err)
	}
	if sc.mustState(schedKeyFiredGoals) == "" {
		set := map[int64]bool{}
		evs, err := sc.pg.MetGoals()
		if err != nil {
			log.Printf("[scheduler] load met goals: %v", err)
		}
		for _, e := range evs {
			set[e.NodeID] = true
		}
		sc.saveFiredGoalSet(set)
	}
	if sc.mustState(schedKeyLastTimeout) == "" {
		evs, err := sc.pg.TimedOutTasksSince(0)
		sc.seedWatermark(schedKeyLastTimeout, evs, err)
	}
	if sc.mustState(schedKeyLastToolCall) == "" {
		evs, err := sc.pg.NewToolCallsSince(0)
		sc.seedWatermark(schedKeyLastToolCall, evs, err)
	}
	if sc.mustState(schedKeyLastTaskCreate) == "" {
		evs, err := sc.pg.NewTasksSince(0)
		sc.seedWatermark(schedKeyLastTaskCreate, evs, err)
	}
}

// seedWatermark saves the highest node id of evs as the watermark key. When the
// events did not load, it saves 0.
func (sc *Scheduler) seedWatermark(key string, evs []db.TaskEvent, loadErr error) {
	if loadErr != nil {
		log.Printf("[scheduler] load events for %s: %v", key, loadErr)
		evs = nil
	}
	sc.setState(key, maxEventID(0, evs))
}

// maxEventID returns the highest node id of evs, or last when it is higher.
func maxEventID(last int64, evs []db.TaskEvent) int64 {
	maxID := last
	for _, e := range evs {
		maxID = max(maxID, e.NodeID)
	}
	return maxID
}

func (sc *Scheduler) step(ctx context.Context) {
	sc.fireTaskSchedules(ctx)
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	if len(triggers) == 0 {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		if err := sc.pg.TouchTriggerFire(tr.ID); err != nil {
			log.Printf("[scheduler] save fire time of trigger %d: %v", tr.ID, err)
		}
		ctx := "\n\n[This run was triggered on schedule]" + now.Format(" 2006-01-02 15:04:05 MST")
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Scheduled trigger · %s", now.Format("15:04")), tr.IntervalMessage+ctx, 0, false, "", "")
	}
}

// fireFindings fires the on_finding triggers for findings above the saved
// watermark. The node id only goes up, so a restart does not fire a finding
// two times.
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last := sc.watermark(schedKeyLastFinding)
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Move the watermark also when no on_finding trigger is active. A finding
	// fires only for the triggers that are active when it comes. If not, a
	// trigger that a user turns on later fires for all old findings at once.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n[This run was triggered by a task reporting a finding]\nFinding: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Finding trigger · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	sc.setState(schedKeyLastFinding, maxID)
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark the goals as used also when no trigger is active. So an on_goal_met
	// trigger that a user turns on later does not fire for all old met goals.
	fired := sc.firedGoalSet()
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n[This run was triggered by a task meeting a goal]\nGoal met: %s", e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Goal trigger · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

// fireTaskTimeouts fires the on_task_timeout triggers for tasks above the saved
// watermark that now have status='timeout'. The task id makes sure that a
// task fires one time only.
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last := sc.watermark(schedKeyLastTimeout)
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Move the watermark also with no active trigger. See fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n[This run was triggered by a task timing out]"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Timeout trigger · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	sc.setState(schedKeyLastTimeout, maxID)
}

// fireTaskCreates fires the on_task_create triggers for new tasks above the
// saved watermark. The task id makes sure that a restart does not fire a task
// two times.
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last := sc.watermark(schedKeyLastTaskCreate)
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Move the watermark also with no active trigger. See fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n[This run was triggered by a task being created]"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Task-created trigger · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	sc.setState(schedKeyLastTaskCreate, maxID)
}

// fireToolCalls fires the on_tool_call triggers for tool calls (tool_result
// rows) above the saved watermark, when the tool name is in the set of the
// trigger. The fire message has the task id, description and goal, the tool
// name, and the input and output, which it cuts to a maximum length.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last := sc.watermark(schedKeyLastToolCall)
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Move the watermark also with no active trigger. See fireFindings.
	maxID := last
	for _, e := range events {
		maxID = max(maxID, e.NodeID)
		if len(want) == 0 {
			continue
		}
		// A failed finding write has no saved finding to report. Keep other
		// tool-error triggers available for the custom triggers of a user.
		if e.ToolIsErr && e.Tool == "report_finding" {
			continue
		}
		sc.fireToolCall(want, e)
	}
	sc.setState(schedKeyLastToolCall, maxID)
}

// fireToolCall starts a run of each trigger in want that selects the tool of e.
func (sc *Scheduler) fireToolCall(want []*db.AgentTrigger, e db.TaskEvent) {
	errTag := ""
	if e.ToolIsErr {
		errTag = "[error] "
	}
	msgCtx := fmt.Sprintf("\n\n[This run was triggered by a tool call]\nTool: %s\nInput: %s\nOutput: %s%s",
		e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
	for _, tr := range want {
		if !containsFold(tr.ToolNames, e.Tool) {
			continue
		}
		if tr.AgentKey == "reporter" && e.Tool == "report_finding" && !shouldTriggerReporterForInput(e.ToolInput) {
			continue
		}
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("Tool trigger · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
	}
}

func shouldTriggerReporterForInput(toolInput string) bool {
	minSev := strings.ToLower(strings.TrimSpace(os.Getenv("LANTERN_REPORTER_MIN_SEVERITY")))
	if minSev == "" {
		return true
	}
	if minSev == "none" || minSev == "off" {
		return false
	}
	minRank := findingSeverityRank(minSev)
	if minRank == 0 {
		return true
	}
	var payload struct {
		Severity string `json:"severity"`
	}
	if err := json.Unmarshal([]byte(toolInput), &payload); err != nil {
		return true
	}
	return findingSeverityRank(payload.Severity) >= minRank
}

func findingSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc cuts s to limit runes. When it cuts s, it adds an ellipsis and the
// length of s.
func trunc(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit]) + fmt.Sprintf("…(truncated, %d characters in total)", len(r))
}

// mustState returns the scheduler state of key. It returns "" when the state is
// not there or does not load.
func (sc *Scheduler) mustState(key string) string {
	v, err := sc.pg.GetSchedState(key)
	if err != nil {
		log.Printf("[scheduler] load state %s: %v", key, err)
		return ""
	}
	return v
}

// watermark returns the watermark of key, or 0 when it is not set.
func (sc *Scheduler) watermark(key string) int64 {
	raw := sc.mustState(key)
	if raw == "" {
		return 0
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		log.Printf("[scheduler] bad watermark %s=%q: %v", key, raw, err)
		return 0
	}
	return v
}

// setState saves the watermark of key and logs a failure.
func (sc *Scheduler) setState(key string, id int64) {
	if err := sc.pg.SetSchedState(key, strconv.FormatInt(id, 10)); err != nil {
		log.Printf("[scheduler] save state %s: %v", key, err)
	}
}

func (sc *Scheduler) firedGoalSet() map[int64]bool {
	out := map[int64]bool{}
	raw := sc.mustState(schedKeyFiredGoals)
	if raw == "" {
		return out
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	b, err := json.Marshal(ids)
	if err != nil {
		log.Printf("[scheduler] encode fired goals: %v", err)
		return
	}
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}
