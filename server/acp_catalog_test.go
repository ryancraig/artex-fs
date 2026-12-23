// Package server holds the HTTP API of Lantern, the task manager and the engine
// that runs the Agents of each task.
package server

import (
	"os"
	"slices"
	"testing"

	"cuelang.org/go/cue"
	"cuelang.org/go/cue/cuecontext"
)

// TestACPCatalogListsEachMCPTool keeps deploy/acp/lantern-catalog.cue in step
// with the tools of /mcp. A tool that is not in the catalog has no keto-cue
// tuple, so an Agent can never call it (ADR-0013).
func TestACPCatalogListsEachMCPTool(t *testing.T) {
	src, err := os.ReadFile("../deploy/acp/lantern-catalog.cue")
	if err != nil {
		t.Fatal(err)
	}
	v := cuecontext.New().CompileBytes(src)
	if v.Err() != nil {
		t.Fatal(v.Err())
	}
	iter, err := v.LookupPath(cue.ParsePath("acp_apis.lantern.mcp_tools")).Fields()
	if err != nil {
		t.Fatal(err)
	}
	var catalog []string
	for iter.Next() {
		catalog = append(catalog, iter.Selector().Unquoted())
	}
	var tools []string
	for _, tool := range (&Server{}).mcpTools() {
		tools = append(tools, tool.Name)
	}
	slices.Sort(catalog)
	slices.Sort(tools)
	if !slices.Equal(catalog, tools) {
		t.Fatalf("catalog tools %v, /mcp tools %v", catalog, tools)
	}
	audience, err := v.LookupPath(cue.ParsePath("acp_apis.lantern.audience")).String()
	if err != nil || audience != "lantern" {
		t.Fatalf("audience=%q err=%v", audience, err)
	}
}
