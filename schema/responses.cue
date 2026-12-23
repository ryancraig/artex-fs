// Closed CUE contracts for the main /api responses. Contract tests compare the
// responses with them, so they have no cost at run time.
package contracts

#ErrorResponse: error!:     string & !=""
#HealthResponse: ok!:       true
#VersionResponse: version!: string & !=""

#SeverityCounts: {_severityFields}

_severityFields: {
	critical!: int & >=0
	high!:     int & >=0
	medium!:   int & >=0
	low!:      int & >=0
}

#TaskResponse: {
	id!:                       string & =~"^[1-9][0-9]*$"
	exploration_id!:           int & >0
	name!:                     string
	remark!:                   string
	category_id?:              int
	category_name?:            string
	pinned!:                   bool
	pinned_at?:                string
	description!:              string
	goal!:                     string
	status!:                   #TaskStatus
	created_at!:               string
	created_unix!:             int
	completed_at!:             string
	completed_unix!:           int
	last_activity_unix!:       int
	run_seconds!:              int & >=0
	active_run_seconds!:       int & >=0
	run_segment_started_unix!: int
	paused!:                   bool
	pause_reason?:             string
	reconnect?: {
		attempt!:    int
		max!:        int
		next_at?:    int
		exhausted!:  bool
		last_error?: string
	}
	queued!: bool
	tokens!: {
		input_tokens!:       int
		output_tokens!:      int
		cache_read_tokens!:  int
		cache_write_tokens!: int
	}
	goals_total!: int & >=0
	goals_met!:   int & >=0
	in_flight!:   int & >=0
	findings!:    #SeverityCounts
	distinct_findings?: {
		_severityFields
		total!:      int & >=0
		reports!:    int & >=0
		unassessed!: int & >=0
	}
	llm_profile_id?: int
	llm_profile_ids!: null | [...int]
	active_llm_profile_id?: int
	llm_failover_state!:    string
	llm_failover_reason?:   string
	source_task_ids!: null | [...string]
	archive_blocked_by_task_id?: string
	company_ids!: null | [...int]
	coverage_enabled!:       bool
	share_global_assets!:    bool
	worker_count!:           int & >=0
	worker_actual_count!:    int & >=0
	worker_target_count!:    int & >=0
	no_result_seconds!:      int & >=0
	no_result_min_findings!: int & >=0
	no_result_min_severity!: string
	stop_reason!:            string
	scope?:                  null | #ScopePolicy
}

#TaskListResponse: {
	tasks!: [...#TaskResponse]
	active!: string
}

#TaskScopeResponse: {
	task_id!: string
	scope!:   null | #ScopePolicy
}

#FindingResponse: {
	id!:         string & !=""
	finding_id?: string
	case_id?:    string
	member_ids?: [...int]
	vulnclass!:               string
	name?:                    string
	severity!:                string
	status!:                  string & !=""
	summary!:                 string
	evidence!:                string
	remark?:                  string
	report?:                  string
	report_conversation_id?:  int
	report_stale!:            bool
	evidence_version!:        int & >=0
	report_evidence_version!: int & >=0
	traffic_count!:           int & >=0
	traffic_bindings?: [...{...}]
	intent_id?:        string
	param_id?:         string
	task_id?:          string
	task_description?: string
	source_task_id?:   string
	inherited?:        bool
	assets?: [...{
		id!:    string
		type!:  string
		label!: string
	}]
	location?: #FindingLocation
	ts!:       string
}

#FindingPageResponse: {
	items!: [...#FindingResponse]
	total!:     int & >=0
	page!:      int & >0
	page_size!: int & >0
}

#FindingListResponse: [...#FindingResponse]
