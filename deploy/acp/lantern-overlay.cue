// keto-cue namespace overlay for Lantern fronted by a dedicated tooling ACP.
// Never deploy this overlay on the ACP instance inside the SSHadowForge target stack (ADR-0010).
package lantern_overlay

namespaces: {
	lantern_target: {
		relations: {
			// Human delegator and AI agent grants on a target scope (e.g. "sshadowforge-staging").
			operators:    ["user", "agent"]
			reviewers:    ["user", "agent"]
			approvers:    ["user"]
			admins:       ["user"]
		}
		permissions: {
			read_task:              "operators | reviewers | admins"
			read_findings:          "operators | reviewers | admins"
			export_sarif:           "operators | reviewers | admins"
			spawn_task:             "operators | admins"
			control_task:           "operators | admins"
			approve_intercept:      "approvers | admins"
			manage_engagement_auth: "admins"
			unsafe_admin:           "admins"
		}
	}
}
