// The catalog entry of Lantern for a tooling ACP (ADR-0013). Copy it into the
// deploy/cue directory of that ACP. Never use the ACP inside a stack that
// Lantern tests (ADR-0010).
//
// Oathkeeper checks the capability of the /mcp endpoint. Lantern checks each
// tool itself: acp/mcp_tool:<env>:lantern/<tool>#invoke for the Agent. ACP
// gives the invoke permission only when the Delegator also has the capability.
package keto

acp_capabilities: {
	"lantern-mcp": description:     "Connect to the MCP server of Lantern"
	"lantern-read": description:    "Read the tasks, findings and reports of Lantern"
	"lantern-create": description:  "Start a security test task in Lantern"
	"lantern-control": description: "Pause, resume and steer a task in Lantern"
}

acp_apis: lantern: {
	audience: "lantern"
	environments: dev: {
		match_host:  "http://127.0.0.1:5655"
		path_prefix: "/dev/lantern"
		upstream:    "http://127.0.0.1:8787"
	}
	endpoints: mcp: {
		method: "POST"
		path:   "/mcp"
		capabilities: ["lantern-mcp"]
	}
	mcp_tools: {
		list_tasks: capabilities: ["lantern-read"]
		get_task: capabilities: ["lantern-read"]
		get_task_graph: capabilities: ["lantern-read"]
		list_task_findings: capabilities: ["lantern-read"]
		export_task_sarif: capabilities: ["lantern-read"]
		export_task_envelope: capabilities: ["lantern-read"]
		list_companies: capabilities: ["lantern-read"]
		list_task_categories: capabilities: ["lantern-read"]
		list_llm_profiles: capabilities: ["lantern-read"]
		list_task_retests: capabilities: ["lantern-read"]
		spawn_task: capabilities: ["lantern-create"]
		pause_task: capabilities: ["lantern-control"]
		resume_task: capabilities: ["lantern-control"]
		add_task_hint: capabilities: ["lantern-control"]
		retest_task_findings: capabilities: ["lantern-control"]
	}
}
