package agent

import (
	"strings"

	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

// constraintBlock formats task constraints as a prompt block for planner and worker runs.
func constraintBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.ListConstraints()
	if err != nil || len(rows) == 0 {
		return ""
	}
	var allow, deny []string
	for _, c := range rows {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		if c.Kind == "allow" {
			allow = append(allow, "- "+text)
		} else {
			deny = append(deny, "- "+text)
		}
	}
	if len(allow) == 0 && len(deny) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Operation constraints (highest priority; they override every exploration/surface-expansion heuristic below; before generating each intent and before executing each action you must first self-check whether it violates them, and if it does, it must not proceed)]:")
	if len(allow) > 0 {
		b.WriteString("\nAllowed operations:\n")
		b.WriteString(strings.Join(allow, "\n"))
	}
	if len(deny) > 0 {
		b.WriteString("\nForbidden operations:\n")
		b.WriteString(strings.Join(deny, "\n"))
	}
	b.WriteString("\n(Discovering a new target/port/host outside the constraints does not mean authorization has been obtained: unless it falls within the allowed range above, record it as an out-of-scope fact and skip it; do not derive intents or execute actions for it.)")
	out := b.String()
	assert.That(out != "", "non-empty constraints must render a block")
	assert.That(len(allow)+len(deny) > 0, "rendered constraints must include at least one entry")
	return out
}
