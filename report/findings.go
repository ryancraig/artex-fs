package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// Export formatters render findings as summary Markdown, single Markdown, or CSV.
// The server layer serializes JSON directly from the DTO.

// sortFindingsForExport orders findings from highest severity to lowest, then newest first.
func sortFindingsForExport(fs []*db.Finding) {
	n := len(fs)
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].Severity), severityRank(fs[j].Severity)
		if ri != rj {
			return ri < rj // a smaller severityRank is more severe
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
	assert.That(len(fs) == n, "sorting findings must preserve slice length")
	if len(fs) >= 2 {
		assert.That(severityRank(fs[0].Severity) <= severityRank(fs[len(fs)-1].Severity), "sorted findings must be ordered by severity")
	}
}

// findingTitle returns a readable finding title: name, class, or "Uncategorized".
func findingTitle(f *db.Finding) string {
	assert.That(f != nil, "finding must not be nil")
	title := nz(f.Name, nz(f.VulnClass, "Uncategorized"))
	assert.That(title != "", "finding title must not be empty")
	return title
}

// FindingsMarkdown combines a batch of findings into one summary Markdown report.
func FindingsMarkdown(fs []*db.Finding, generatedAt time.Time) string {
	items := append([]*db.Finding(nil), fs...)
	assert.That(len(items) == len(fs), "copied findings slice must preserve length")
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# Findings Summary Report\n\n")
	fmt.Fprintf(&b, "- **Generated at**: %s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Total findings**: %d\n\n", len(items))

	writeFindingsSummaryTable(&b, items)

	if len(items) == 0 {
		b.WriteString("_No matching findings._\n")
		out := b.String()
		assert.That(strings.HasPrefix(out, "# Findings Summary Report"), "empty findings markdown must start with heading")
		return out
	}

	b.WriteString("## Finding Details\n\n")
	for i, f := range items {
		writeFindingMarkdownEntry(&b, i, f)
	}
	out := b.String()
	assert.That(strings.HasPrefix(out, "# Findings Summary Report"), "findings markdown must start with heading")
	return out
}

func writeFindingsSummaryTable(b *strings.Builder, items []*db.Finding) {
	assert.That(b != nil, "markdown builder must not be nil")
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	b.WriteString("## Summary\n\n")
	b.WriteString("| Severity | Count |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "Critical"}, {"high", "High"}, {"medium", "Medium"}, {"low", "Low"},
	} {
		fmt.Fprintf(b, "| %s | %d |\n", s.label, counts[s.key])
	}
	if counts["unassessed"] > 0 {
		fmt.Fprintf(b, "| Pending assessment | %d |\n", counts["unassessed"])
	}
	b.WriteString("\n")
	assert.That(b.Len() > 0, "summary table must write content")
}

func writeFindingMarkdownEntry(b *strings.Builder, idx int, f *db.Finding) {
	assert.That(b != nil, "markdown builder must not be nil")
	assert.That(f != nil, "finding entry must not be nil")
	assert.That(idx >= 0, "finding entry index must be non-negative")
	fmt.Fprintf(b, "### %d. [%s] %s\n\n", idx+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(b, "- **Class**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(b, "- **Status**: %s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(b, "- **Task**: %s\n", desc)
	}
	fmt.Fprintf(b, "- **Found at**: %s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(b, "%s\n\n", s)
	}
	if rm := strings.TrimSpace(f.Remark); rm != "" {
		fmt.Fprintf(b, "**Notes:**\n\n%s\n\n", rm)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(b, "**Evidence:**\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("**Detailed report:**\n\n")
		b.WriteString(rep)
		b.WriteString("\n\n")
	}
	b.WriteString(findingTrafficMarkdown(f, false))
	b.WriteString("---\n\n")
}

// SingleFindingMarkdown renders one finding as a standalone Markdown document.
func SingleFindingMarkdown(f *db.Finding, generatedAt time.Time) string {
	assert.That(f != nil, "finding must not be nil")
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **Class**: %s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **Severity**: %s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **Status**: %s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **Task**: %s\n", desc)
	}
	fmt.Fprintf(&b, "- **Found at**: %s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## Overview\n\n%s\n\n", s)
	}
	if rm := strings.TrimSpace(f.Remark); rm != "" {
		fmt.Fprintf(&b, "## Notes\n\n%s\n\n", rm)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## Evidence\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## Detailed Report\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	out := b.String()
	assert.That(strings.HasPrefix(out, "# ["), "single finding markdown must start with severity heading")
	return out
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`) // semscope: allow(NASA-P10-06) compiled regexp constant

// FindingFilename builds a safe .md filename for one finding per file.
// It strips path separators and control characters to keep zip paths valid.
func FindingFilename(f *db.Finding) string {
	assert.That(f != nil, "finding must not be nil")
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	if f.ExportCaseID > 0 {
		name = fmt.Sprintf("case_%d_%s_%s", f.ExportCaseID, sev, title)
	}
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// Defensive: strip one more path layer to rule out zip slip.
	name = path.Base(name)
	if len(name) > 120 {
		name = name[:120]
	}
	out := name + ".md"
	assert.That(strings.HasSuffix(out, ".md"), "finding filename must end with .md")
	assert.That(!strings.Contains(out, "/"), "finding filename must not contain slash")
	return out
}

// FindingsCSV renders a batch of findings as CSV with a UTF-8 BOM for Excel.
// It keeps summary fields only; use Markdown or JSON when you need full text.
func FindingsCSV(fs []*db.Finding) []byte {
	items := append([]*db.Finding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	err := w.Write([]string{"ID", "Name", "Class", "Severity", "Status", "Task", "Found at", "Summary", "Notes", "Traffic evidence count", "Traffic evidence IDs"})
	assert.That(err == nil, "in-memory CSV header write must succeed")
	for _, f := range items {
		id := fmt.Sprintf("%d", f.ID)
		if f.ExportCaseID > 0 {
			id = fmt.Sprintf("case:%d", f.ExportCaseID)
		}
		err = w.Write([]string{
			csvSafeCell(id),
			csvSafeCell(findingTitle(f)),
			csvSafeCell(f.VulnClass),
			csvSafeCell(nz(f.Severity, "info")),
			csvSafeCell(nz(f.Status, "pending")),
			csvSafeCell(f.TaskDescription),
			f.CreatedAt.Format("2006-01-02 15:04:05"),
			csvSafeCell(strings.TrimSpace(f.Summary)),
			csvSafeCell(strings.TrimSpace(f.Remark)),
			fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
		})
		assert.That(err == nil, "in-memory CSV row write must succeed")
	}
	w.Flush()
	assert.That(w.Error() == nil, "in-memory CSV flush must succeed")
	out := buf.Bytes()
	assert.That(bytes.HasPrefix(out, []byte("\xEF\xBB\xBF")), "CSV output must start with UTF-8 BOM")
	return out
}

// csvSafeCell blocks spreadsheet formulas in CSV cells.
// It adds a single quote when a cell starts with =, +, -, @, tab, or CR.
func csvSafeCell(s string) string {
	if s == "" {
		return s
	}
	out := s
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		out = "'" + s
	}
	assert.That(len(out) >= len(s), "escaped CSV cell must not shrink input")
	assert.That(len(out) <= len(s)+1, "escaped CSV cell must add at most one prefix byte")
	return out
}

func findingTrafficIDs(f *db.Finding) string {
	assert.That(f != nil, "finding must not be nil")
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	assert.That(len(ids) == len(f.TrafficBindings), "traffic ID count must match bindings")
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.Finding, attachments bool) string {
	assert.That(f != nil, "finding must not be nil")
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## Linked Traffic Evidence\n\n")
	fmt.Fprintf(&out, "Evidence version: %d; bindings: %d.\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("Evidence has changed; the detailed report is pending update.\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **Evidence #%d · %s** — `%s %s`, status code %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [Request](evidence/%d/%d/request.http) · [Response](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	outStr := out.String()
	assert.That(strings.Contains(outStr, "## Linked Traffic Evidence"), "traffic markdown must include heading")
	return outStr
}
