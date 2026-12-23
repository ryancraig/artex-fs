package agent

import (
	"github.com/infrashift/lantern/db"
	"github.com/infrashift/lantern/internal/assert"
)

const (
	scopeOverviewRulesPerCompany = 30
	scopeOverviewRulesTotal      = 60
	scopeOverviewEntries         = 30
	scopeOverviewValueRunes      = 200
)

const scopeOverviewNote = "The test scope the operator set for this task: the scope rules of the companies linked to it (companies) and the targets stated on the task itself (entries). " +
	"It is where testing is authorized, together with any target the operator named in the task description or goal. " +
	"A rule is a boundary, not a discovered asset: a range listed here says nothing about which hosts in it are alive. " +
	"On a new task list_assets is empty because nothing has been recorded yet, so start discovery from these ranges and domains; assets appear as they are found and recorded. " +
	"When a rule_count is larger than the rules shown, the Planner reads every rule of that company with list_companies."

// scopeOverview builds the bounded task scope snapshot for graph_overview.
func (t *ToolSet) scopeOverview() map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	if t.taskID <= 0 {
		return nil
	}
	out := map[string]any{}
	if companies := t.scopeOverviewCompanies(); len(companies) > 0 {
		out["companies"] = companies
	}
	if items, total := t.scopeOverviewEntries(); total > 0 {
		out["entries"] = items
		out["entry_count"] = total
	}
	if len(out) == 0 {
		return nil
	}
	out["note"] = scopeOverviewNote
	assert.That(out["note"] != nil, "scope overview must include guidance note")
	return out
}

func (t *ToolSet) scopeOverviewCompanies() []map[string]any {
	if t.cs == nil {
		return nil
	}
	scopes, err := t.cs.TaskCompanyScopes(t.taskID, scopeOverviewRulesPerCompany, scopeOverviewRulesTotal)
	if err != nil || len(scopes) == 0 {
		return nil
	}
	companies := make([]map[string]any, 0, len(scopes))
	for _, c := range scopes {
		rules := make([]map[string]any, 0, len(c.Rules))
		for _, r := range c.Rules {
			rules = append(rules, map[string]any{
				"kind":  r.Kind,
				"value": truncateRunes(scopeRuleValue(r), scopeOverviewValueRunes),
			})
		}
		companies = append(companies, map[string]any{
			"company_id": c.CompanyID,
			"company":    c.Company,
			"rules":      rules,
			"rule_count": c.RuleCount,
		})
	}
	assert.That(len(companies) == len(scopes), "company scope overview count mismatch")
	return companies
}

func (t *ToolSet) scopeOverviewEntries() (rows []map[string]any, total int) {
	if t.as == nil {
		return nil, 0
	}
	entries, total, err := t.as.ListStatedTaskScope(t.taskID, scopeOverviewEntries)
	if err != nil || total <= 0 {
		return nil, 0
	}
	items := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		items = append(items, map[string]any{
			"kind":   e.Kind,
			"value":  truncateRunes(firstNonEmpty(e.Domain, e.Net, e.Value), scopeOverviewValueRunes),
			"source": e.Source,
		})
	}
	assert.That(len(items) == len(entries), "scope entry overview count mismatch")
	return items, total
}

func scopeRuleValue(r db.ScopeRule) string {
	val := firstNonEmpty(r.Domain, r.Net, r.Value, r.Raw)
	assert.That(val == "" || val == r.Domain || val == r.Net || val == r.Value || val == r.Raw, "rule value must come from rule fields")
	return val
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
