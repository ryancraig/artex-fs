package db

import (
	"fmt"
	"strconv"

	"github.com/infrashift/lantern/internal/assert"
)

// Intercept activity lookup sentinel errors.
const (
	ErrInterceptTaskDeleted          = sentinelError("task has been deleted or archived")
	ErrInterceptSessionDeleted       = sentinelError("the corresponding conversation or execution record has been deleted or does not exist")
	ErrInterceptExecutionUnavailable = sentinelError("no uniquely matching original tool call found; the record may have been deleted, or the legacy approval did not save a correlation ID")
)

// InterceptExecution holds the source activity location for one intercept row.
type InterceptExecution struct {
	ConversationID *int64     `json:"conversation_id,omitempty"`
	TaskID         *string    `json:"task_id,omitempty"`
	Session        string     `json:"session"`
	Seq            int64      `json:"seq"`
	Items          []Activity `json:"-"`
}

func (d *DB) resolveInterceptExecQuery(approval *InterceptDetail) (query string, scope any, err error) {
	assert.That(d != nil, "DB must not be nil")
	if approval.ConversationID != nil {
		return `SELECT id, NULL::bigint, COALESCE(worker,''), kind, COALESCE(tool,''), tool_use_id, is_error, COALESCE(summary,''), created_at, NULL::integer FROM conversation_activities WHERE conversation_id=$1`,
			*approval.ConversationID, nil
	}
	if approval.TaskID == nil {
		return "", nil, ErrInterceptExecutionUnavailable
	}
	taskID, parseErr := strconv.ParseInt(*approval.TaskID, 10, 64)
	if parseErr != nil || taskID <= 0 {
		return "", nil, ErrInterceptExecutionUnavailable
	}
	var exists bool
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	if err := d.queryRowBG(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND archived_at IS NULL AND deleted_at IS NULL)`, taskID).Scan(&exists); err != nil {
		return "", nil, err
	}
	if !exists {
		return "", nil, ErrInterceptTaskDeleted
	}
	return `SELECT id, node_id, COALESCE(worker,''), kind, COALESCE(tool,''), tool_use_id, is_error, COALESCE(summary,''), created_at, main_seg FROM activity WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1 AND archived_at IS NULL AND deleted_at IS NULL)`,
		taskID, nil
}

func (d *DB) fetchInterceptExecItems(query string, scope any, toolUseID string) (items []Activity, err error) {
	assert.That(d != nil, "DB must not be nil")
	assert.That(d.DB != nil, "underlying sql.DB must not be nil")
	rows, err := d.queryBG(query+` AND tool_use_id=$2 AND kind IN ('tool_use','tool_result') ORDER BY id LIMIT 3`, scope, toolUseID)
	if err != nil {
		return nil, err
	}
	assert.That(rows != nil, "SQL rows must not be nil")
	defer func() {
		if closeErr := rows.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}()
	for rows.Next() {
		var a Activity
		if scanErr := rows.Scan(&a.ID, &a.NodeID, &a.Worker, &a.Kind, &a.Tool, &a.ToolUseID, &a.IsError, &a.Summary, &a.CreatedAt, &a.MainSeg); scanErr != nil {
			return nil, scanErr
		}
		items = append(items, a)
	}
	return items, rows.Err()
}

func validateInterceptExecItems(items []Activity, toolName string) error {
	if len(items) == 0 {
		return ErrInterceptSessionDeleted
	}
	assert.That(len(items) > 0, "items must not be empty")
	if len(items) > 2 {
		return ErrInterceptExecutionUnavailable
	}
	call := items[0]
	if call.Kind != "tool_use" || call.Tool != toolName {
		return ErrInterceptExecutionUnavailable
	}
	if len(items) == 2 {
		result := items[1]
		if result.Kind != "tool_result" || result.Worker != call.Worker ||
			(result.Tool != "" && result.Tool != call.Tool) ||
			!sameOptionalInt64(call.NodeID, result.NodeID) ||
			!sameMainSegment(call.MainSeg, result.MainSeg) {
			return ErrInterceptExecutionUnavailable
		}
	}
	return nil
}

func formatInterceptExecSession(call Activity) (string, error) {
	switch {
	case call.Worker == "mainagent":
		seg := 0
		if call.MainSeg != nil {
			seg = *call.MainSeg
		}
		return fmt.Sprintf("main:%d", seg), nil
	case call.Worker == "planner":
		return "plan", nil
	case call.NodeID != nil:
		return fmt.Sprintf("intent:%d", *call.NodeID), nil
	default:
		return "", ErrInterceptExecutionUnavailable
	}
}

// GetInterceptExecution locates the recorded tool_use and tool_result pair for one intercept row.
func (d *DB) GetInterceptExecution(id int64) (*InterceptExecution, error) {
	assert.That(d != nil, "DB must not be nil")
	approval, err := d.GetInterceptDetail(id)
	if err != nil || approval == nil {
		return nil, err
	}
	audit := approval.Audit
	if audit == nil || audit.Correlation != "exact" || audit.ToolUseID == "" {
		return nil, ErrInterceptExecutionUnavailable
	}
	query, scope, err := d.resolveInterceptExecQuery(approval)
	if err != nil {
		return nil, err
	}
	items, err := d.fetchInterceptExecItems(query, scope, audit.ToolUseID)
	if err != nil {
		return nil, err
	}
	if err := validateInterceptExecItems(items, approval.ToolName); err != nil {
		return nil, err
	}
	out := &InterceptExecution{
		ConversationID: approval.ConversationID,
		TaskID:         approval.TaskID,
		Seq:            items[0].ID,
		Items:          items,
	}
	if approval.ConversationID == nil {
		session, sessionErr := formatInterceptExecSession(items[0])
		if sessionErr != nil {
			return nil, sessionErr
		}
		out.Session = session
	}
	return out, nil
}

func sameOptionalInt64(a, b *int64) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

func sameMainSegment(a, b *int) bool {
	av, bv := 0, 0
	if a != nil {
		av = *a
	}
	if b != nil {
		bv = *b
	}
	return av == bv
}
