// Closed CUE contracts for the /api request bodies. An unknown field is an
// error. A field without a default can be absent, and the handler gives the
// reason when it needs that field.
package contracts

// A database ID. Some clients send it as a string of digits.
#RequestID: null | int & >=0 | string

#IDList: null | [...int & >0]

#StringList: null | [...string]

#JSONObjects: null | [...null | {[string]: _}]

#ToggleRequest: {
	enabled!: bool
}

// ---- Companies and assets

#CompanyScopeInputs: null | [...string | #CompanyScopeInput]

#CompanyScopeInput: {
	kind?: "" | "domain" | "ip" | "cidr" | "icp" | "keyword"
	value: string
}

#CreateCompanyRequest: {
	name?:  string
	logo?:  string
	scope?: #CompanyScopeInputs
}

#AddCompanyScopeRequest: {
	scope?:  #CompanyScopeInputs
	reason?: string
	reset?:  bool
}

#DeleteCompanyRequest: {
	delete_assets?: bool
}

#SetAuthRequest: {
	auth?: #JSONObjects
}

#DeleteAssetsRequest: {
	ids?: #IDList
}

#PortService: {
	port?:    int & >=0 & <=65535
	service?: string
}

#InsertAsset: {
	type?:           string
	domain?:         string
	icp?:            string
	record_type?:    string
	record_value?:   #StringList
	ip?:             string
	bound_domains?:  #StringList
	open_ports?:     null | [...#PortService]
	app_name?:       string
	bundle_id?:      string
	category?:       string
	description?:    string
	app_icp?:        string
	url?:            string
	technologies?:   #StringList
	status_code?:    null | int & >=0 & <=999
	content_length?: null | int
	page_title?:     string
	favicon_mmh3?:   string
	auth?:           #JSONObjects
	service_ip?:     string
	port?:           int & >=0 & <=65535
	service_name?:   string
	method?:         string
	params?:         #JSONObjects
}

#InsertAssetsRequest: {
	task_id?: int & >=0
	assets?:  null | [...#InsertAsset]
}

#AttachTaskAssetsRequest: {
	asset_ids?:      #IDList
	source_summary?: string
	scope?:          #CompanyScopeInputs
}

#TaskScopeAddRequest: {
	kind?:   string
	value?:  string
	reason?: string
}

#SyncDatasourceRequest: {
	url?:     string
	api_key?: string
}

#SyncRunRequest: {
	dimension?:      "" | "project" | "task"
	targets?:        #StringList
	asset_types?:    #StringList
	create_company?: bool
	page_size?:      int & >=0
}

// ---- Sign-in settings

#SaveBasicAuthRequest: {
	enabled?:  null | bool
	username?: null | string
	password?: string
}

// ---- Command rules and the safety judge

#AssetInterceptKind: "exact_domain" | "exact_url" | "exact_ip" | "fuzzy_domain" | "fuzzy_ip" | "fuzzy_url" | "cidr"

#AssetInterceptRuleRequest: {
	enabled?: bool
	kind!:    #AssetInterceptKind
	pattern!: string
	note?:    string
}

#TaskInterceptRuleRequest: {
	enabled?: bool
	action?:  "" | "block" | "allow"
	kind!:    #AssetInterceptKind
	pattern!: string
	note?:    string
}

#InterceptRuleRequest: {
	name?:            string
	enabled?:         bool
	priority?:        int
	match_target?:    "tool_name" | "tool_input"
	match_type?:      "string" | "regex"
	pattern?:         string
	action?:          "allow" | "deny" | "ask"
	message?:         string
	timeout_enabled?: bool
	timeout_seconds?: int & >=0
	timeout_action?:  "" | "allow" | "deny"
}

#InterceptDecisionRequest: {
	decision!: "allowed" | "denied"
}

#InterceptToolsRequest: {
	enabled_tools?: #StringList
}

#JudgeConfigRequest: {
	enabled?:                  bool
	profile_id?:               int & >=0
	prompt?:                   string
	timeout_seconds?:          int
	retry_count?:              int
	retry_interval_ms?:        int
	fail_action?:              "" | "allow" | "ask" | "deny"
	ask_timeout_seconds?:      int
	ask_timeout_action?:       "" | "allow" | "deny"
	incomplete_script_action?: "" | "ask" | "model"
	confidence_threshold?:     number & >=0 & <=1
}

// ---- Tasks

#GoalRequest: {
	text?:      string
	vulnclass?: string
}

#ConstraintRequest: {
	text?: string
	kind?: string
}

#ControlIntentRequest: {
	action!: "pause" | "resume" | "cancel"
	reason?: string
	mode?:   string
}

#WorkerMessageRequest: {
	message?:    string
	request_id?: string
}

#SideQuestionRequest: {
	question?:          string
	client_request_id?: string
}

#TaskLLMProfilesRequest: {
	llm_profile_ids?:       #IDList
	active_llm_profile_id?: null | int & >=0
}

#DeleteTaskRequest: {
	delete_assets?:      bool
	delete_traffic?:     bool
	delete_files?:       bool
	delete_findings?:    bool
	delete_llm_records?: bool
}

#ArchiveBatchRequest: {
	task_ids?:    #StringList
	archive_ids?: #IDList
}

#TaskCategoryRequest: {
	name?: null | string
}

#SetTaskCategoryRequest: {
	category_id?: #RequestID
}

#SetTasksCategoryRequest: {
	task_ids?:    #StringList
	category_id?: #RequestID
}

#ControlTasksRequest: {
	task_ids?: #StringList
	action!:   #TaskAction
}

#TaskMetadataRequest: {
	name?:                null | string
	remark?:              null | string
	pinned?:              null | bool
	share_global_assets?: null | bool
	worker_count?:        null | int
}

#ScheduleMetadataRequest: {
	name?:   null | string
	remark?: null | string
}

// ---- Findings

#FindingStatus: "pending" | "in_progress" | "confirmed" | "resolved" | "fixed" | "false_positive" | "ignored" | "duplicate" | "risk_accepted"

#FindingFilters: {
	severity?:    string
	status?:      string
	vulnclass?:   string
	task_id?:     string
	q?:           string
	from?:        string
	to?:          string
	asset_scope?: string
}

#FindingCaseRequest: {
	task_id?:         #RequestID
	finding_id?:      #RequestID
	finding_ids?:     null | [...#RequestID]
	case_id?:         #RequestID
	filters?:         null | #FindingFilters
	version?:         int & >=0
	title?:           string
	reason?:          string
	report?:          string
	severity?:        string
	severity_reason?: string
	page?:            int & >=0
}

#PatchFindingRequest: {
	status?:    null | #FindingStatus
	severity?:  null | string
	name?:      null | string
	vulnclass?: null | string
	summary?:   null | string
	evidence?:  null | string
	report?:    null | string
	remark?:    null | string
}

#DeleteFindingsRequest: {
	scope?:   string
	ids?:     null | [...#RequestID]
	filters?: null | #FindingFilters
}

#DeepenFindingRequest: {
	description?: string
}

#IntelligenceStatusRequest: {
	status?: string
}

#StartRetestRequest: {
	notes?: string
}

#TrafficRoleRequest: "" | "baseline" | "proof" | "verification" | "supporting"

#TrafficRefRequest: {
	traffic_id!: string
	role?:       #TrafficRoleRequest
	note?:       string
}

#BindTrafficRequest: {
	traffic_refs?: null | [...#TrafficRefRequest]
}

#EditTrafficRequest: {
	version!:     int & >=0
	role?:        null | #TrafficRoleRequest
	note?:        null | string
	binding_ids?: #StringList
}

#DeleteTrafficHostsRequest: {
	hosts?: #StringList
}

// ---- Conversations and agents

#ChatAttachment: {
	name?: string
	path?: string
	size?: int & >=0
	abs?:  string
}

#ChatRequest: {
	message?:     string
	attachments?: null | [...#ChatAttachment]
	seg?:         null | int
}

#ConversationMessageRequest: {
	message?:     string
	attachments?: null | [...#ChatAttachment]
}

#CreateConversationRequest: {
	agent_key?:      string
	title?:          string
	llm_profile_id?: null | int & >=0
}

#UpdateConversationRequest: {
	llm_profile_id?: null | int & >=0
}

#RenameConversationRequest: {
	title?:  null | string
	pinned?: null | bool
}

#DeleteConversationsRequest: {
	ids?: #IDList
}

#CreateAgentRequest: {
	key?:         string
	name?:        string
	description?: string
}

#UpdateAgentRequest: {
	name?:        string
	description?: string
}

#AgentConfigRequest: {
	max_turns?:            null | int
	run_seconds?:          null | int
	web_search?:           null | bool
	interactive_shell?:    null | bool
	llm_profile_id?:       #RequestID
	trigger_run_mode?:     null | "" | "serial" | "parallel"
	trigger_merge_mode?:   null | "" | "by_task" | "all" | "none"
	trigger_max_parallel?: null | int
}

#SavePromptRequest: {
	template?: string
	note?:     string
}

#PreviewPromptRequest: {
	template?: string
	sample?: null | {[string]: string}
}

#WrapupRequest: {
	prompt?:    string
	max_turns?: null | int
}

#AgentVisibilityRequest: {
	mcp?:   #IDList
	skill?: #StringList
}

#ToggleSkillVisibilityRequest: {
	agent_id?:   int & >=0
	skill_name?: string
	visible?:    bool
}

#ToggleVisibilityRequest: {
	agent_id?:    int & >=0
	kind?:        string
	resource_id?: int & >=0
	visible?:     bool
}

#TriggerRequest: {
	enabled?:              bool
	interval_sec?:         int & >=0
	on_finding?:           bool
	on_goal_met?:          bool
	on_task_timeout?:      bool
	on_tool_call?:         bool
	on_task_create?:       bool
	interval_message?:     string
	finding_message?:      string
	goal_message?:         string
	task_timeout_message?: string
	tool_call_message?:    string
	task_create_message?:  string
	tool_names?:           #StringList
}

// ---- Tools, skills and files

#CustomToolKind: "command" | "script" | "http" | "shell"

#CustomToolRequest: {
	key?:         string
	description?: string
	schema?:      null | {...}
	agents?:      #StringList
	enabled?:     bool
	kind!:        #CustomToolKind
	exec?:        null | {...}
	deferred?:    bool
}

#TestToolRequest: {
	kind!:   #CustomToolKind
	exec?:   null | {...}
	params?: null | {[string]: _}
}

#UpdateToolRequest: {
	description?: string
	schema?:      null | {...}
	agents?:      #StringList
	enabled?:     bool
}

#MCPServerRequest: {
	id?:        int & >=0
	name?:      string
	transport?: "" | "stdio" | "http" | "sse"
	command?:   string
	args?:      _
	env?:       _
	url?:       string
	enabled?:   bool
	insecure?:  bool
	tools?:     #StringList
}

#CreateSkillRequest: {
	name?:          string
	description?:   string
	license?:       string
	compatibility?: string
	mcps?:          #StringList
	instructions?:  string
}

#UpdateSkillRequest: {
	mcps?:          #StringList
	description?:   null | string
	license?:       null | string
	compatibility?: null | string
}

#FileContentRequest: {
	content?: string
}

#PathRequest: {
	path?: string
}

#WriteFileRequest: {
	path?:    string
	content?: string
}

// ---- LLM providers

#RetryRule: {
	attempts?:    int & >=0
	interval_ms?: int & >=0
}

#RetryOverride: {
	connect?: #RetryRule
	empty?:   #RetryRule
	stream?:  #RetryRule
}

#LLMRetryPolicyRequest: {
	connect?: #RetryRule
	empty?:   #RetryRule
	stream?:  #RetryRule
	breaker?: #RetryRule
	intent?:  #RetryRule
}

#SetLLMRequest: {
	provider?:         string
	model?:            string
	base_url?:         string
	proxy?:            string
	api_key?:          string
	rate_per_second?:  number & >=0
	rate_per_minute?:  number & >=0
	context_window_k?: int & >=0
	thinking_type?:    string
	reasoning_effort?: string
}

#TestLLMRequest: {
	provider?:           string
	model?:              string
	base_url?:           string
	proxy?:              string
	api_key?:            string
	thinking_type?:      string
	reasoning_effort?:   string
	profile_id?:         null | int & >=0
	streaming?:          null | bool
	session_header_key?: string
}

#LLMProfileRequest: {
	id?:                 int & >=0
	name?:               string
	format?:             string
	base_url?:           string
	proxy?:              string
	model?:              string
	api_key?:            string
	api_key_hint?:       string
	rate_per_second?:    number & >=0
	rate_per_minute?:    number & >=0
	context_window_k?:   int & >=0
	thinking_type?:      string
	reasoning_effort?:   string
	is_default?:         bool
	priority?:           int
	pool_exclude?:       bool
	streaming?:          null | bool
	max_tokens?:         int & >=0
	max_tokens_field?:   string
	session_header_key?: string
	retry?:              #RetryOverride
}

#ProfileIDRequest: {
	id?: int & >=0
}

#ListModelsRequest: {
	provider?:   string
	base_url?:   string
	api_key?:    string
	proxy?:      string
	profile_id?: null | int & >=0
}

// ---- MCP access

#MCPServerSettingsRequest: {
	enabled?:         null | bool
	allowed_ips?:     #StringList
	trusted_proxies?: #StringList
}

#CreateMCPTokenRequest: {
	name?:               string
	scopes?:             null | [...string]
	company_ids?:        null | [...int]
	max_active_tasks?:   int
	max_tasks_per_hour?: int
	expires_in_days?:    int
}

// ---- Alerts

#AlertFilter: {
	min_severity?:      string
	task_ids?:          #IDList
	asset_ids?:         #IDList
	vulnclass_include?: #StringList
	vulnclass_exclude?: #StringList
	on_status_change?:  bool
}

#AlertChannelRequest: {
	name?:         null | string
	kind?:         null | string
	enabled?:      null | bool
	mode?:         null | "realtime" | "digest"
	config?:       null | {[string]: _}
	filter?:       null | #AlertFilter
	rate_per_min?: null | int
}

// ---- Proxies and settings

#ProxyStrategy: null | "" | "sequential" | "random"

#ImportProxyPoolRequest: {
	text?:                          string
	timed_enabled?:                 null | bool
	interval_seconds?:              null | int
	on_failure?:                    null | bool
	strategy?:                      #ProxyStrategy
	health_fail_threshold?:         null | int
	health_cooldown_seconds?:       null | int
	health_check_interval_seconds?: null | int
}

#UpdateProxyRequest: {
	url?:     null | string
	name?:    null | string
	remark?:  null | string
	enabled?: null | bool
}

#TestEgressProxyRequest: {
	global_proxy?: string
	probe_url?:    null | string
	resume?:       bool
}

#WorkerPool: {
	profile_id!: #RequestID
	workers?:    int
}

#SettingsRequest: {
	traffic_capture?:                      null | bool
	browser_screenshot_enabled?:           null | bool
	browser_screenshot_timestamp_enabled?: null | bool
	opsec_enabled?:                        null | bool
	agent_traffic_binding?:                null | bool
	task_intelligence_enabled?:            null | bool
	task_auto_title_enabled?:              null | bool
	chat_auto_title_enabled?:              null | bool
	credential_agent_enabled?:             null | bool
	credential_traffic_binding?:           null | bool
	llm_record?:                           null | bool
	web_search_enabled?:                   null | bool
	web_search_backend?:                   null | string
	brave_search_api_key?:                 null | string
	tavily_search_api_key?:                null | string
	deepseek_search_api_key?:              null | string
	web_search_proxy?:                     null | string
	global_proxy?:                         null | string
	proxy_rotate_timed_enabled?:           null | bool
	proxy_rotate_interval_seconds?:        null | int
	proxy_rotate_on_failure?:              null | bool
	proxy_rotate_strategy?:                #ProxyStrategy
	proxy_health_fail_threshold?:          null | int
	proxy_health_cooldown_seconds?:        null | int
	proxy_health_check_interval_seconds?:  null | int
	proxy_reconnect_max_attempts?:         null | int
	proxy_reconnect_interval_seconds?:     null | int
	show_egress_ip?:                       null | bool
	egress_probe_url?:                     null | string
	python_interpreter?:                   null | string
	workers?:                              null | int
	worker_pools?:                         null | [...#WorkerPool]
	task_concurrency_enabled?:             null | bool
	task_concurrency_limit?:               null | int
	llm_pool_enabled?:                     null | bool
	llm_pool_bind_fallback?:               null | bool
	constraints_inject_planner?:           null | bool
	constraints_inject_worker?:            null | bool
	noa_compaction?:                       null | bool
	notify_enabled?:                       null | bool
	notify_public_base_url?:               null | string
	notify_digest_interval_min?:           null | int
}

#TestWebSearchRequest: {
	web_search_backend?:      string
	web_search_proxy?:        string
	brave_search_api_key?:    string
	tavily_search_api_key?:   string
	deepseek_search_api_key?: string
}

#ReasonRequest: {
	reason?: string
}

#TaskTemplateRequest: {
	name?:            null | string
	description?:     null | string
	goal?:            null | string
	remark?:          null | string
	category_id?:     null | int & >=0
	intercept_rules?: null | [...#TaskInterceptRuleRequest]
	worker_count?:    null | int
}

#RepeaterRequest: {
	http_version?: string
	method?:       null | string
	url?:          string
	headers?: null | {[string]: string}
	body?:                 string
	timeout_ms?:           int
	insecure_skip_verify?: bool
	use_recording_proxy?:  null | bool
}

#CaseSuggestionRequest: {
	accept!:      bool
	exclude_ids?: #StringList
}
