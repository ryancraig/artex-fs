// Closed CUE contracts for the results that /mcp gives to an external agent. A
// field that is not in a contract, for example a secret, cannot go out.
package contracts

#TaskStatus: "created" | "queued" | "running" | "paused" | "done" | "failed" | "timeout"

_taskRow: {
	id!:          string & =~"^[1-9][0-9]*$"
	name!:        string
	description!: string
	goal!:        string
	status!:      #TaskStatus
	run_seconds!: int & >=0
	created_at!:  string
	company_ids!: [...int & >0]
	findings!: {
		total!:    int & >=0
		critical!: int & >=0
		high!:     int & >=0
		medium!:   int & >=0
		low!:      int & >=0
	}
	category_id?:   int
	category_name?: string
	parent_ref?:    string
}

#MCPTaskRow: {_taskRow}

#MCPListTasksResult: {
	tasks!: [...#MCPTaskRow]
	total!:     int & >=0
	truncated!: bool
}

#MCPGetTaskResult: {
	_taskRow
	goals_total!:      int & >=0
	goals_met!:        int & >=0
	running_workers!:  int & >=0
	completed_at?:     string
	pause_reason?:     string
	stop_reason?:      string
	last_activity_at?: string
}

#MCPListTaskFindingsResult: [...#MCPFindingRow]

#MCPFindingRow: {
	id!:              int
	task_id!:         int
	state!:           string
	summary!:         null | string
	vulnclass?:       string
	severity?:        string
	finding_id?:      int
	finding_node_id?: int
	traffic_count?:   int & >=0
	intent_id?:       int
	source_task_id?:  int
	inherited?:       bool
}

#MCPListCompaniesResult: {
	companies!: [...{
		id!:          int
		name!:        string
		asset_count!: int & >=0
		scope_rules!: int & >=0
	}]
}

#MCPListTaskCategoriesResult: {
	categories!: [...{
		id!:         int
		name!:       string
		task_count!: int & >=0
	}]
}

#MCPListLlmProfilesResult: {
	profiles!: [...{
		id!:        int
		name!:      string
		model!:     string
		format!:    string
		is_active!: bool
	}]
}

#MCPTaskStateResult: {
	task_id!: string & =~"^[1-9][0-9]*$"
	status!:  #TaskStatus
	warning?: string
}

// One retest of a batch
#MCPRetestRow: {
	retest_id!:      int & >0
	finding_id!:     int & >0
	status!:         "pending" | "running" | "completed" | "failed" | "stopped"
	verdict?:        "" | #RetestVerdict
	verified?:       bool
	tested_version?: string
	error?:          string
}

#MCPRetestTaskFindingsResult: {
	task_id!:  string & =~"^[1-9][0-9]*$"
	batch_id!: string & !=""
	queued!: [...#MCPRetestRow]
	skipped!: [...{
		finding_id!: int & >0
		reason!:     string & !=""
	}]
}

#MCPListTaskRetestsResult: {
	task_id!: string & =~"^[1-9][0-9]*$"
	retests!: [...#MCPRetestRow]
}

#MCPSpawnTaskResult:  #MCPTaskStateResult
#MCPPauseTaskResult:  #MCPTaskStateResult
#MCPResumeTaskResult: #MCPTaskStateResult

// The contract names each part of the overview. It closes the credentials,
// because they must not contain a secret.
#MCPGetTaskGraphResult: {
	task?: {description!: string, goal!: string}
	goals!: [...]
	hints!: [...]
	open_intents!: [...]
	running_intents!: [...]
	recent_done_intents!: [...]
	done_intents_total?: int & >=0
	frontier_open!:      int & >=0
	findings_total!:     int & >=0
	facts!:              int & >=0
	finding_list!: [...]
	recent_facts!: [...]
	cold_digests?: [...]
	cold_digests_more?: [...int]
	related_tasks!: [...]
	scope?: {...}
	coverage?: {...}
	credentials?: {
		note!: string
		companies!: [...{
			company_id!: int
			company!:    string
			credentials!: [...#CredentialSummary]
		}]
	}
}

#CredentialSummary: {
	type?:           string
	username?:       string
	status?:         string
	principal_kind?: string
	subject?:        string
	delegator?:      string
	target?:         string
	key_id?:         string
	description?:    string
}
