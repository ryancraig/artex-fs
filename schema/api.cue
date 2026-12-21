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
	name?:                   string
	description?:            string
	goal:                    string & !=""
	remark?:                 string
	category_id?:            int & >0
	company_ids?:            [...int & >0]
	source_task_ids?:        [...string & !=""]
	llm_profile_id?:         int & >0
	llm_profile_ids?:        [...int & >0]
	worker_count?:           int & >=0 & <=50
	coverage_enabled?:       bool
	share_global_assets?:    bool
	seed_first_intent?:      bool
	timeout_seconds?:        int & >=0
	no_result_seconds?:      int & >=0
	no_result_min_findings?: int & >=0
	no_result_min_severity?: "" | #Severity
	intercept_rules?:        null | [...#TaskInterceptRuleRequest]
	plan_heartbeat_seconds?: int & >=0
	schedule?:               #ScheduleRequest
	scope?:                  #ScopePolicy
}

#ScheduleRequest: {
	name?:              string
	enabled?:           bool | null
	timezone_mode?:     string
	schedule_type?:     string
	run_date?:          string
	end_date?:          string
	weekdays?:          null | [...int & >=1 & <=7]
	start_time?:        string
	end_time?:          string
	start_immediately?: bool
	task_ids?:          null | [...int & >0]
}

#MCPRPCRequest: {
	jsonrpc: "2.0"
	id?:     int | string | null
	method?: string
	params?: _
}

#MCPSpawnTaskInput: {
	goal!:              string & !=""
	description?:       string
	name?:              string
	company_ids?:       [...int & >0]
	category_id?:       int & >=0
	llm_profile_id?:    int & >=0
	parent_ref?:        "" | #MCPTaskID
	timeout_seconds?:   int & >=0
	seed_first_intent?: bool
	scope?:             #ScopePolicy
}

// #MCPTaskID accepts a task ID as a number or as a string of digits.
#MCPTaskID: (int & >0) | (string & =~"^[1-9][0-9]*$")

#MCPTaskIDInput: {
	task_id!: #MCPTaskID
}

#MCPListTasksInput: {
	company_id?:  int & >=0
	category_id?: int & >=0
	status?:      string
	limit?:       int & >=0 & <=500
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

#MCPAddTaskHintInput: {
	task_id!: #MCPTaskID
	text?:    string
	hints?: [...{text!: string & !=""}]
}
