package agent

import (
	"context"
	"encoding/json"
	"unicode/utf8"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/infrashift/lantern/internal/assert"
)

const credentialNoteRunes = 200

const credentialOverviewNote = "Credentials the operator supplied for this engagement, stored on the companies linked to this task. " +
	"They are authorized for use on targets inside the test scope: plan and test with them (authenticated testing, password reuse, lateral movement) instead of treating the targets as unauthenticated only. " +
	"Secret values are not shown here; call list_credentials to read them. Credentials found during testing are separate: they are on assets (list_assets with has_auth==true)."

// credentialOverview builds the secret-free credential summary for graph_overview.
func (t *ToolSet) credentialOverview() map[string]any {
	assert.That(t != nil, "tool set must not be nil")
	if t.cs == nil || t.taskID <= 0 {
		return nil
	}
	creds, err := t.cs.TaskCredentials(t.taskID)
	if err != nil || len(creds) == 0 {
		return nil
	}
	companies := make([]map[string]any, 0, len(creds))
	for _, c := range creds {
		entries := make([]map[string]any, 0, len(c.Credentials))
		for _, entry := range c.Credentials {
			entries = append(entries, summarizeCredentialEntry(entry))
		}
		companies = append(companies, map[string]any{
			"company_id":  c.CompanyID,
			"company":     c.Company,
			"credentials": entries,
		})
	}
	assert.That(len(companies) == len(creds), "company credential summary count mismatch")
	return map[string]any{"note": credentialOverviewNote, "companies": companies}
}

func summarizeCredentialEntry(entry map[string]any) map[string]any {
	item := map[string]any{}
	for _, key := range []string{"type", "username", "status", "principal_kind", "subject", "delegator", "target", "key_id"} {
		if v, ok := entry[key].(string); ok && v != "" {
			item[key] = v
		}
	}
	if note, ok := entry["description"].(string); ok && note != "" {
		item["description"] = truncateRunes(note, credentialNoteRunes)
	}
	assert.That(item != nil, "summarized credential item must not be nil")
	return item
}

func truncateRunes(s string, n int) string {
	assert.That(n >= 0, "truncate rune limit must be non-negative")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	out := string([]rune(s)[:n]) + "..."
	assert.That(utf8.RuneCountInString(out) == n+3, "truncated string rune count mismatch")
	return out
}

func (t *ToolSet) listCredentials() actool.CoreTool {
	assert.That(t != nil, "tool set must not be nil")
	tool := readTool(
		"list_credentials",
		"Return the credentials the operator supplied for this engagement, with their secret values: the ones stored on the companies linked to the current task. "+
			"Each entry has type, username, password or token, description (where it works) and status. They are authorized for use on targets inside the test scope. "+
			"The graph overview lists which ones exist; call this when you are about to use one. "+
			"Credentials found during testing are not here: they are on the asset they were found on (list_assets with has_auth==true), and new ones are recorded with insert_assets.",
		obj(map[string]any{}),
		listCredentialsRunner{ts: t},
	)
	assert.That(tool != nil, "list_credentials tool must not be nil")
	return tool
}

type listCredentialsRunner struct{ ts *ToolSet }

func (r listCredentialsRunner) Run(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
	assert.That(r.ts != nil && ctx != nil, "tool set and context required")
	if r.ts.cs == nil {
		return actool.Errorf("list_credentials not enabled: CompanyStore is not initialized"), nil
	}
	if r.ts.taskID <= 0 {
		return actool.Errorf("list_credentials only works inside a task: company credentials are given to the tasks the operator linked the company to"), nil
	}
	creds, err := r.ts.cs.TaskCredentials(r.ts.taskID)
	if err != nil {
		return toolErr("failed to query credentials: " + err.Error())
	}
	count := 0
	for _, c := range creds {
		count += len(c.Credentials)
	}
	assert.That(count >= 0, "credential count must be non-negative")
	return jsonResult(map[string]any{"count": count, "companies": creds})
}
