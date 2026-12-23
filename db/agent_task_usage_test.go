package db

import (
	"strconv"
	"testing"
	"time"
)

// TestAgentTaskUsage checks the counts of the task limits of an ACP Agent. A
// finished or deleted task counts for the hour, but it is not open.
func TestAgentTaskUsage(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open test database: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := d.Close(); closeErr != nil {
			t.Errorf("close: %v", closeErr)
		}
	})
	agent := "agent-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	var ids []int64
	for i := range 3 {
		task, createErr := d.CreateTask("agent usage "+strconv.Itoa(i), "goal", nil, 0, 0)
		if createErr != nil {
			t.Fatal(createErr)
		}
		ids = append(ids, task.ID)
		t.Cleanup(func() { cleanupExec(d, `DELETE FROM tasks WHERE id=$1`, task.ID) })
	}
	if _, err = d.ExecContext(t.Context(), `UPDATE tasks SET agent=$1 WHERE id = ANY($2::bigint[])`, agent, ids); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ExecContext(t.Context(), `UPDATE tasks SET status='done' WHERE id=$1`, ids[1]); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ExecContext(t.Context(), `UPDATE tasks SET deleted_at=now() WHERE id=$1`, ids[2]); err != nil {
		t.Fatal(err)
	}
	lastHour, open, err := d.AgentTaskUsage(t.Context(), agent)
	if err != nil || lastHour != 3 || len(open) != 1 || open[0] != ids[0] {
		t.Fatalf("lastHour=%d open=%v err=%v", lastHour, open, err)
	}
	if _, err = d.ExecContext(t.Context(), `UPDATE tasks SET created_at=now() - interval '2 hours' WHERE id = ANY($1::bigint[])`, ids); err != nil {
		t.Fatal(err)
	}
	lastHour, open, err = d.AgentTaskUsage(t.Context(), agent)
	if err != nil || lastHour != 0 || len(open) != 1 {
		t.Fatalf("after an hour: lastHour=%d open=%v err=%v", lastHour, open, err)
	}
}
