// Closed CUE contracts for Lantern agent write tools.
package contracts

#Severity:    "critical" | "high" | "medium" | "low"
#Confidence:  "observed" | "inferred"
#TrafficRole: "baseline" | "proof" | "verification" | "supporting"
#RetestVerdict: "reproduced" | "fixed" | "inconclusive"
#ConstraintType: "allow" | "deny"

// #IDRef accepts a positive integer or a positive decimal string.
#IDRef: (int & >0) | (string & =~"^[1-9][0-9]*$")

#TrafficRef: {
	traffic_id: string & !=""
	role?:      "" | #TrafficRole | *"supporting"
	note?:      string
}

#ReportFindingInput: {
	vulnclass:         string & !=""
	name?:             string
	severity:          #Severity
	summary:           string & !=""
	evidence?:         string
	force?:            bool | *false
	intent_id?:        #IDRef
	asset_ids?:        [...#IDRef]
	traffic_refs?:     [...#TrafficRef]
	evidence_hint_id?: #IDRef
}

#IntentItem: {
	summary:     string & !=""
	asset_ids?:  [...#IDRef]
	parent_ids?: [...#IDRef]
	priority?:   int & >=0 & <=10 | *5
}

#AddIntentInput: {
	intents?:    [#IntentItem, ...#IntentItem]
	summary?:    string & !=""
	asset_ids?:  [...#IDRef]
	parent_ids?: [...#IDRef]
	priority?:   int & >=0 & <=10
	if intents == _|_ {summary!: _}
}

#FactItem: {
	summary:       string & !=""
	detail?:       string
	evidence?:     string
	confidence?:   #Confidence
	intent_id?:    #IDRef
	asset_ids?:    [...#IDRef]
	intelligence?: [...#RecordIntelligenceInput]
}

#RecordFactInput: {
	facts?:        [#FactItem, ...#FactItem]
	summary?:      string & !=""
	detail?:       string
	evidence?:     string
	confidence?:   #Confidence
	intent_id?:    #IDRef
	asset_ids?:    [...#IDRef]
	intelligence?: [...#RecordIntelligenceInput]
	if facts == _|_ {summary!: _}
}

#ProveGoalInput: {
	goal_id:     #IDRef
	evidence_id: #IDRef
	reason?:     string
}

#GoalMetInput: {
	reason: string & !=""
}

#GoalItem: {
	text:       string & !=""
	vulnclass?: string
}

#SetGoalsInput: {
	goals?:     [#GoalItem, ...#GoalItem]
	text?:      string & !=""
	vulnclass?: string
	if goals == _|_ {text!: _}
}

#ConstraintItem: {
	type: #ConstraintType
	text: string & !=""
}

#SetConstraintsInput: {
	constraints?: [#ConstraintItem, ...#ConstraintItem]
	type?:        #ConstraintType
	text?:        string & !=""
	if constraints == _|_ {
		type!: _
		text!: _
	}
}

#RecordFindingRetestResultInput: {
	verdict:  #RetestVerdict
	summary:  string & !=""
	evidence: string & !=""
}

#NodeDetailInput: {
	id: #IDRef
}

#ListFactsInput: {
	limit?:  int
	before?: int & >=0
	q?:      string
}

#NoInput: {}

#ListGoalsInput:       #NoInput
#ListFindingsInput:    #NoInput
#ListCredentialsInput: #NoInput
#GraphOverviewInput:   #NoInput
#ListTasksInput:       #NoInput
#ListLlmProfilesInput: #NoInput

#GetFindingRetestContextInput: #NoInput

#ExpandDigestInput: {
	id!: #IDRef
}

#HintItem: {
	text!:         string & !=""
	asset_ids?:    [...#IDRef]
	traffic_refs?: [...#TrafficRef]
}

#AddHintInput: {
	hints?:        [...#HintItem]
	text?:         string
	asset_ids?:    [...#IDRef]
	traffic_refs?: [...#TrafficRef]
}

#RecordIntelligenceInput: {
	kind!:       "credential" | "lead" | "sensitive_data"
	title!:      string & !=""
	content!:    string & !=""
	evidence!:   string & !=""
	confidence!: #Confidence
	status?:     string
	asset_ids?:  [...int & >0]
}

#IntentIDInput: {
	intent_id!: #IDRef
}

#KillWorkInput:        #IntentIDInput
#GetWorkerOutputInput: #IntentIDInput

#SteerWorkInput: {
	intent_id!: #IDRef
	message!:   string & !=""
}

#GetWorkerTraceInput: {
	intent_id!: #IDRef
	q?:         string
	step_ids?:  [...(int | string)]
	limit?:     int
}

#SearchAllWorkerTracesInput: {
	q!:     string & !=""
	limit?: int
}

// ---- Assets

#AddCompanyScopeInput: {
	company!: string & !=""
	scope!:   string
	reason?:  string
	logo?:    string
}

#ScopeEntry: {
	kind!:  string
	value!: string
}

#AddTaskScopeInput: {
	entries?: [...#ScopeEntry]
	kind?:    string
	value?:   string
	reason?:  string
}

#ListAssetsInput: {
	dsl?:    string
	type?:   string
	id?:     int
	ids?:    [...int]
	limit?:  int
	offset?: int & >=0
}

#ListUntestedAssetsInput: {
	type?:      string
	page?:      int
	page_size?: int
}

#ListCompaniesInput: {
	search?: string
}

#IngestScanOutputInput: {
	path!:   string & !=""
	format?: "" | "auto" | "nmap" | "nuclei" | "httpx" | "ffuf"
}

#DeleteAssetsByHostInput: {
	host!: string & !=""
}

#AssetAuth: {
	type?:        "password" | "token" | "api_key" | "cookie" | "ssh_key" | "hash" | "other"
	username?:    string
	password?:    string
	token?:       string
	description?: string
	status?:      "unverified" | "valid" | "invalid"
}

#AssetItem: {
	type!:           "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint"
	domain?:         string
	icp?:            string
	record_type?:    string
	record_value?:   [...string]
	ip?:             string
	bound_domains?:  [...string]
	open_ports?:     [...{port!: int & >=0 & <=65535, service?: string}]
	app_name?:       string
	bundle_id?:      string
	category?:       string
	description?:    string
	app_icp?:        string
	company_id?:     int & >0
	url?:            string
	technologies?:   [...string]
	status_code?:    int & >=0 & <=999
	content_length?: int
	page_title?:     string
	favicon_mmh3?:   string
	auth?:           [...#AssetAuth]
	service_name?:   string
	port?:           int & >=0 & <=65535
	method?:         string
	params?:         [...{...}]
}

// The tool checks each asset with #AssetItem, so one incorrect asset does not
// stop the batch.
#InsertAssetsInput: {
	assets!: [...{...}]
}

// ---- Tools that name a task

#TaskID: string & !=""

#TaskIDInput: {
	task_id!: #TaskID
}

#PauseTaskInput:            #TaskIDInput
#GetTaskGraphInput:         #TaskIDInput
#ListTaskFindingsInput:     #TaskIDInput
#ListTaskWorkerTracesInput: #TaskIDInput

#ResumeTaskInput: {
	task_id?: string
}

#SpawnTaskInput: {
	description!:            string
	goal!:                   string & !=""
	parent_ref?:             string
	source_task_ids?:        [...string]
	llm_profile_id?:         int & >=0 | string
	no_result_seconds?:      int & >=0
	no_result_min_findings?: int & >=0
	no_result_min_severity?: "" | #Severity
	timeout_seconds?:        int & >=0
	plan_heartbeat_seconds?: int & >=0
	seed_first_intent?:      bool
}

#AddTaskHintInput: {
	task_id!:      #TaskID
	hints?:        [...#HintItem]
	text?:         string
	asset_ids?:    [...#IDRef]
	traffic_refs?: [...#TrafficRef]
}

#SetTaskGoalsInput: {
	task_id!:   #TaskID
	goals?:     [...#GoalItem]
	text?:      string
	vulnclass?: string
}

#AddTaskIntentInput: {
	task_id!:    #TaskID
	intents?:    [...#IntentItem]
	summary?:    string
	asset_ids?:  [...#IDRef]
	parent_ids?: [...#IDRef]
	priority?:   int & >=0 & <=10
}

#GetTaskWorkerTraceInput: {
	task_id!:   #TaskID
	intent_id!: #IDRef
	step_ids?:  [...(int | string)]
}

#SearchTaskWorkerTracesInput: {
	task_id!: #TaskID
	q!:       string & !=""
}

#GetTaskNodeDetailInput: {
	task_id!: #TaskID
	id!:      #IDRef
}

// ---- Finding records

#UpdateFindingReportInput: {
	finding_id!:       #IDRef
	report!:           string & !=""
	evidence_version?: int & >=0
}

#GetFindingTrafficInput: {
	finding_id!: #IDRef
	binding_id?: #IDRef
	side?:       "" | "request" | "response"
	offset?:     int & >=0
	length?:     int & >=0
}

#BindFindingTrafficInput: {
	finding_id!:   #IDRef
	traffic_refs!: [#TrafficRef, ...#TrafficRef]
}

#SearchFindingDuplicatesInput: {
	finding_id!: #IDRef
	page?:       int & >=0
}

#GetFindingRecordInput: {
	finding_id!: #IDRef
}

#MergeFindingRecordsInput: {
	task_id!:     #IDRef
	finding_ids!: [#IDRef, ...#IDRef]
	title!:       string & !=""
	reason!:      string & !=""
}

#GetFindingCaseInput: {
	case_id!: #IDRef
	page?:    int & >=0
}

#UpdateFindingCaseReportInput: {
	case_id!:         #IDRef
	version!:         int & >=0
	title!:           string & !=""
	report!:          string & !=""
	severity!:        #Severity
	severity_reason!: string & !=""
}

#CompleteFindingCaseReviewInput: {
	summary!: string & !=""
	decisions!: [...{
		finding_id!:          #IDRef
		verdict!:             "independent" | "merged"
		reason!:              string & !=""
		root_cause_evidence!: string & !=""
	}]
}

// ---- Platform

#CreateSkillInput: {
	name!:         string & !=""
	description!:  string & !=""
	instructions?: string
}

#UpdateSkillFileInput: {
	name!:    string & !=""
	content!: string
	file?:    string
}

#CustomToolInput: {
	key!:         string & !=""
	kind!:        #CustomToolKind
	description?: string
	exec?:        {...}
	schema?:      {...}
	agents?:      [...string]
	deferred?:    bool
	enabled?:     bool
}

#CreateCustomToolInput: #CustomToolInput
#UpdateCustomToolInput: #CustomToolInput

#CreateMcpInput: {
	name!:      string & !=""
	transport!: "stdio" | "http" | "sse"
	command?:   string
	args?:      [...string]
	env?:       {[string]: string}
	url?:       string
	enabled?:   bool
	insecure?:  bool
}

#UpdateMcpInput: {
	id!:        int & >0
	name!:      string & !=""
	transport!: "stdio" | "http" | "sse"
	command?:   string
	args?:      [...string]
	env?:       {[string]: string}
	url?:       string
	enabled?:   bool
	insecure?:  bool
}
