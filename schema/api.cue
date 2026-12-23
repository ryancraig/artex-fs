// Closed CUE contracts for HTTP API and /mcp requests.
package contracts

#TaskAction: "pause" | "resume"

#AuthInitRequest: {
	password: string & !=""
}

#AuthLoginRequest: {
	username?: string
	password:  string & !=""
}

#AuthChangePasswordRequest: {
	old_password: string & !=""
	new_password: string & !=""
}

#SetActiveTaskRequest: {
	id: string & !=""
}

#TaskControlRequest: {
	action: #TaskAction
}

#CreateTaskRequest: {
	name?:        string
	description?: string
	goal:         string & !=""
	remark?:      string
	category_id?: int & >0
	company_ids?: [...int & >0]
	source_task_ids?: [...string & !=""]
	llm_profile_id?: int & >0
	llm_profile_ids?: [...int & >0]
	worker_count?:           int & >=0 & <=50
	coverage_enabled?:       bool
	share_global_assets?:    bool
	seed_first_intent?:      bool
	timeout_seconds?:        int & >=0
	no_result_seconds?:      int & >=0
	no_result_min_findings?: int & >=0
	no_result_min_severity?: "" | #Severity
	intercept_rules?: null | [...#TaskInterceptRuleRequest]
	plan_heartbeat_seconds?: int & >=0
	schedule?:               #ScheduleRequest
	scope?:                  #ScopePolicy
}

#ScheduleRequest: {
	name?:          string
	enabled?:       bool | null
	timezone_mode?: string
	schedule_type?: string
	run_date?:      string
	end_date?:      string
	weekdays?: null | [...int & >=1 & <=7]
	start_time?:        string
	end_time?:          string
	start_immediately?: bool
	task_ids?: null | [...int & >0]
}

#MCPRPCRequest: {
	jsonrpc: "2.0"
	id?:     int | string | null
	method?: string
	params?: _
}

#MCPSpawnTaskInput: {
	// Task goal: what to test and what to achieve. Put the target address (URL/domain/IP) here
	goal!: string & !=""
	// Task description (a short title)
	description?: string
	// Optional: task name
	name?: string
	// Ids of the associated companies (see list_companies), at most 32. Required when the token is restricted to companies
	company_ids?: [...int & >0]
	// Optional: task category id (see list_task_categories)
	category_id?: int & >=0
	// Optional: LLM profile id (see list_llm_profiles); omitted = use the currently active profile
	llm_profile_id?: int & >=0
	// Optional: parent task id, to link parent and child
	parent_ref?: "" | #MCPTaskID
	// Optional: task-level timeout in seconds; when reached the task wraps up and ends. Omitted or 0 = no limit
	timeout_seconds?: int & >=0
	// Optional: can be enabled for simple tasks to skip the first planning round and start testing directly; default false
	seed_first_intent?: bool
	// Authorized scope of the task. It needs an allowed host or CIDR, unless the server has a scope policy file. The policy file also applies, and the stricter policy has priority
	scope?: #ScopePolicy
}

// #MCPTaskID accepts a task ID as a number or as a string of digits.
#MCPTaskID: (string & =~"^[1-9][0-9]*$") | (int & >0)

#MCPTaskIDInput: {
	// Task id
	task_id!: #MCPTaskID
}

#MCPListTasksInput: {
	// Optional: only list tasks associated with this company (see list_companies)
	company_id?: int & >=0
	// Optional: only list tasks in this task category (see list_task_categories)
	category_id?: int & >=0
	// Optional: filter by status, e.g. running / paused / queued / created / completed / timeout
	status?: string
	// Number of entries to return; default 100, maximum 500
	limit?: int & >=0 & <=500
}

#MCPGetTaskInput:            #MCPTaskIDInput
#MCPGetTaskGraphInput:       #MCPTaskIDInput
#MCPListTaskFindingsInput:   #MCPTaskIDInput
#MCPExportTaskSarifInput:    #MCPTaskIDInput
#MCPExportTaskEnvelopeInput: #MCPTaskIDInput
#MCPPauseTaskInput:          #MCPTaskIDInput
#MCPResumeTaskInput:         #MCPTaskIDInput

#MCPListCompaniesInput: {}
#MCPListTaskCategoriesInput: {}
#MCPListLlmProfilesInput: {}

#MCPHint: {
	// Hint text
	text!: string & !=""
}

#MCPRetestTaskFindingsInput: {
	// Task id
	task_id!: #MCPTaskID
	// Notes for each retest
	notes?: string
	// Version or build of the target under test
	tested_version?: string
	// Findings to retest. If absent, each open finding of the task
	finding_ids?: [...int & >0]
}

#MCPListTaskRetestsInput: #MCPTaskIDInput

#MCPAddTaskHintInput: {
	// Task id
	task_id!: #MCPTaskID
	// Hint text (single hint)
	text?: string
	// Several hints
	hints?: [...#MCPHint]
}
