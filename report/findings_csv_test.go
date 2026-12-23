package report

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/infrashift/lantern/db"
)

func TestFindingsCSVEscapesFormulaCells(t *testing.T) {
	t.Parallel()
	f := &db.Finding{
		ID:              1,
		Name:            "=cmd|' /C calc'!A0",
		VulnClass:       "+XSS",
		Severity:        "high",
		Status:          "confirmed",
		TaskDescription: "@SUM(1,2)",
		Summary:         "-1+1",
		Remark:          "\t=HYPERLINK(\"http://evil\")",
		CreatedAt:       time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC),
	}
	raw := FindingsCSV([]*db.Finding{f})
	raw = bytes.TrimPrefix(raw, []byte("\xEF\xBB\xBF"))
	records, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("rows=%d, want 2", len(records))
	}
	row := records[1]
	// Name, Class, Task, Summary, Notes must all be single-quote escaped.
	for _, idx := range []int{1, 2, 5, 7, 8} {
		if !strings.HasPrefix(row[idx], "'") {
			t.Errorf("col %d = %q, expected leading single quote to block formula evaluation", idx, row[idx])
		}
	}
}
