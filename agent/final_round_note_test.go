package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/infrashift/lantern/db"
)

func TestFinalRoundNote(t *testing.T) {
	ctx := context.Background()
	if got := finalRoundNote(ctx); got != "" {
		t.Errorf("a usual round got a note: %q", got)
	}
	timeout := finalRoundNote(WithTaskClock(ctx, TaskClock{DeadlineUnix: 1, Final: true}))
	if !strings.Contains(timeout, plannerTaskTimeoutDefault) {
		t.Errorf("a timeout round: %q", timeout)
	}
	idle := finalRoundNote(WithTaskClock(ctx, TaskClock{Final: true, Reason: db.StopReasonNoNewFindings}))
	if !strings.Contains(idle, plannerIdleStopDefault) || strings.Contains(idle, "timeout limit") {
		t.Errorf("an idle stop round: %q", idle)
	}
}
