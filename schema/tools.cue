// Closed CUE contracts for Lantern agent write tools.
package contracts

import "strings"

#Severity:       "critical" | "high" | "medium" | "low"
#Confidence:     "observed" | "inferred"
#TrafficRole:    "baseline" | "proof" | "verification" | "supporting"
#RetestVerdict:  "reproduced" | "fixed" | "inconclusive"
#ConstraintType: "allow" | "deny"

// #IDRef accepts a positive integer or a positive decimal string.
#IDRef: (int & >0) | (string & =~"^[1-9][0-9]*$")

#TrafficRef: {
	// real traffic ID
	traffic_id: string & !=""
	// baseline / proof / verification / supporting
	role?: "" | #TrafficRole | *"supporting"
	// what conclusion this traffic supports
	note?: string
}

#ReportFindingInput: {
	// Vulnerability class
	vulnclass: string & !=""
	// Finding name
	name?: string
	// critical|high|medium|low
	severity: #Severity
	// Finding summary
	summary: string & !=""
	// Evidence/PoC text. Necessary for a critical or high finding without traffic_refs
	evidence?: string
	// Optional: set true to record a finding even when it shares the same deterministic fingerprint (weakness + target + endpoint/param) as an existing finding in this task
	force?: bool | *false
	// Intent id in the current task
	intent_id?: #IDRef
	// Affected asset ids
	asset_ids?: [...#IDRef]
	// Optional; for HTTP/HTTPS findings first search and verify one by one that the requests/responses really support the finding's conclusion, then fill in the real IDs in reproduction order. For non-HTTP findings such as TCP, or when nothing was captured or no exact record can be found, omit it or pass [] - this does not block reporting; explain the reason in evidence and provide other verifiable evidence. Do not guess IDs, infer an association from domain/time, or repeat a probe merely to capture a missing request. Roles: baseline = normal control / proof = proof of the vulnerability / verification = additional verification / supporting = supporting evidence.
	traffic_refs?: [...#TrafficRef]
	// Optional: ID of the hint node in this task that corresponds to this finding; its structured traffic_refs are carried over automatically; it must not reference an inherited hint or another finding's hint
	evidence_hint_id?: #IDRef
	// Structured position of the weakness. It identifies the finding: use the same values for the same weakness, also in a later task
	location!: #FindingLocation
	if severity == "critical" || severity == "high" {
		_proof: [
			if evidence != _|_ if (evidence & string) != _|_ if evidence =~ "\\S" {true},
			if traffic_refs != _|_ if (traffic_refs & [_, ...]) != _|_ {true},
			if evidence_hint_id != _|_ {true},
			error("a critical or high finding must have evidence or traffic_refs"),
		][0]
	}
}

#Weakness: =~"^CWE-[1-9][0-9]{0,4}$"

#FindingLocation: {
	// The most specific CWE identifier of the weakness, e.g. CWE-89
	weakness!: #Weakness
	// Host name or IP address, with the port when it is not 80 or 443. No scheme and no path
	target!: =~"^[^\\s/?#@]+$"
	// HTTP method. Necessary when there is a path
	method?: "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "TRACE" | "CONNECT"
	// URL path without the query, e.g. /api/orders/17
	path?: =~"^/[^\\s?#]*$"
	// Name of the affected parameter, header, cookie, JSON field or service setting. Not its value
	parameter?: strings.MaxRunes(128) & =~"\\S"
	if path != _|_ {
		method!: _
	}
}

// Kind of work of the intent: recon, exploit or verify. An operator can run each kind on a different LLM profile.
#IntentTier: "recon" | "exploit" | "verify"

#IntentItem: {
	// Summary of the exploration direction
	summary: string & !=""
	asset_ids?: [...#IDRef]
	parent_ids?: [...#IDRef]
	priority?: int & >=0 & <=10 | *5
	// Kind of work (optional): recon finds the attack surface, exploit tests one weakness, verify confirms a finding with a new test.
	tier?: #IntentTier
}

#AddIntentInput: {
	// [Prefer this] Array of exploration directions to add, processed in order. Each element has the same fields as the top-level fields below (summary/asset_ids/parent_ids/priority). The returned ids has the same length and order as this array.
	intents?: [#IntentItem, ...#IntentItem]
	// [Single] Describe this exploration direction in one sentence: what to do + why. Stating the direction clearly is enough; it does not depend on asset ids.
	summary?: string & !=""
	// The TARGET ASSET ids this direction will test/attack (**pass them whenever possible**; 0/1/many; these are asset ids returned by list_assets, not exploration node ids): which assets (sites/endpoints/parameters/hosts, etc.) this exploration direction targets. Whenever the direction revolves around specific assets, be sure to pass them - this is the structured marker of "which targets this exploration hits", used for coverage deduplication and for linking the intent into the asset chain. Leave it empty only for purely global recon with genuinely no specific target asset.
	asset_ids?: [...#IDRef]
	// Upstream anchor ids (optional; 0/1/many): which CONFIRMED facts/findings this direction was derived from. **Only ids of existing fact/finding nodes are allowed, never intents/goals/hints** - an intent must be anchored on confirmed knowledge, driven by discoveries rather than planned out of thin air. When several facts jointly produce one new intent pass all of them; for a brand-new top-level recon direction leave it empty (it is attached automatically to the task's starting origin fact).
	parent_ids?: [...#IDRef]
	// Priority 0-10, default 5
	priority?: int & >=0 & <=10
	// Kind of work (optional): recon finds the attack surface, exploit tests one weakness, verify confirms a finding with a new test.
	tier?: #IntentTier
	if intents == _|_ {summary!: _}
}

#FactItem: {
	summary:     string & !=""
	detail?:     string
	evidence?:   string
	confidence?: #Confidence
	intent_id?:  #IDRef
	asset_ids?: [...#IDRef]
	intelligence?: [...#RecordIntelligenceInput]
}

#RecordFactInput: {
	// [Use when there are several distinct conclusions] Array of facts; each element has the same fields as the top-level fields below (summary/detail/evidence/confidence/intent_id/asset_ids); an omitted intent_id falls back to the top-level intent_id. The returned ids has the same length and order as this array.
	facts?: [#FactItem, ...#FactItem]
	// A ONE-SENTENCE SUMMARY of this exploration's conclusion (a summary of detail)
	summary?: string & !=""
	// Details of this fact: put all the observations from this exploration in here
	detail?: string
	// ONE LINE of key evidence: the command + the one or two output lines that best prove the conclusion. Keep it concise and do not paste large chunks of output (details go in detail).
	evidence?: string
	// observed (seen directly in the output) | inferred (deduced from symptoms). Negative conclusions must be labelled truthfully.
	confidence?: #Confidence
	// Id of the intent that produced this fact (the intent you were assigned; in a batch it is the default for every item)
	intent_id?: #IDRef
	// Related asset ids (optional; 0/1/many): which assets this fact involves
	asset_ids?: [...#IDRef]
	intelligence?: [...#RecordIntelligenceInput]
	if facts == _|_ {summary!: _}
}

#ProveGoalInput: {
	// Goal node id
	goal_id: #IDRef
	// Id of the finding/fact node that proves it
	evidence_id: #IDRef
	// Why this evidence satisfies the goal
	reason?: string
}

#GoalMetInput: {
	// Why the goals are met (must be evidence that the goals are truly met, not a round-ending reason such as "no new direction this round")
	reason: string & !=""
}

#GoalItem: {
	// One independently verifiable final goal
	text: string & !=""
	// Optional: the corresponding vulnerability class, e.g. SQLi/IDOR
	vulnclass?: string
}

#SetGoalsInput: {
	// [Prefer this] Array of goals to add, processed in order. Each element: text (required; one independently verifiable final goal) + vulnclass (optional). The returned ids has the same length and order as this array.
	goals?: [#GoalItem, ...#GoalItem]
	// [Single] One independently verifiable final goal
	text?: string & !=""
	// [Single] The corresponding vulnerability class (if clear), e.g. SQLi/IDOR; may be left empty for business-logic goals
	vulnclass?: string
	if goals == _|_ {text!: _}
}

#ConstraintItem: {
	type: #ConstraintType
	text: string & !=""
}

#SetConstraintsInput: {
	// [Prefer this] Array of constraints to add, processed in order. Each element: text (required; one constraint) + type (allow|deny). The returned ids has the same length and order as this array.
	constraints?: [#ConstraintItem, ...#ConstraintItem]
	// [Single] allow (permit) or deny (forbid); defaults to deny
	type?: #ConstraintType
	// [Single] The content of one operating constraint
	text?: string & !=""
	if constraints == _|_ {
		type!: _
		text!: _
	}
}

#RecordFindingRetestResultInput: {
	verdict: #RetestVerdict
	// Summary of this retest's verdict
	summary: string & !=""
	// Markdown: the actual steps, observations, controls and basis for the verdict this time; if it cannot be confirmed, list what was checked and the blocking reason
	evidence: string & !=""
	// IDs of the traffic that this retest recorded, as replay_finding_request or the traffic tools give them. A fixed verdict needs at least one
	proof_traffic_ids?: [...#TrafficID]
	if verdict == "fixed" {
		proof_traffic_ids!: [#TrafficID, ...#TrafficID]
	}
}

// The ID of one recorded HTTP exchange
#TrafficID: string & =~"^[0-9A-Za-z._-]{1,64}$"

#ReplayFindingRequestInput: {
	// Position of the traffic evidence of the finding. 0 is the first. Default 0
	binding?: int & >=0 & <=49
}

#NodeDetailInput: {
	// Exploration graph node id (not an asset id)
	id: #IDRef
}

#ListFactsInput: {
	// Number of entries to return, default 20, max 100
	limit?: int
	// Pagination cursor: return only older facts whose id is less than this value; omitted or 0 = newest page
	before?: int & >=0
	// Filter by keyword in the fact summary (case-insensitive); omitted = no filter
	q?: string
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
	// digest node id (from the overview's cold_digests)
	id!: #IDRef
}

#HintItem: {
	// Hint content
	text!: string & !=""
	asset_ids?: [...#IDRef]
	// Optional: verified traffic references that correspond to the specific vulnerability in this hint, in order; after the handover, report_finding can pass evidence_hint_id to carry these references.
	traffic_refs?: [...#TrafficRef]
}

#AddHintInput: {
	// [Prefer this] Array of hints to add, processed in order. Each element has the same fields as the top-level fields below (text/asset_ids/traffic_refs). The returned ids has the same length and order as this array.
	hints?: [...#HintItem]
	// [Single] Hint content, e.g. 'focus on digging into post-authentication endpoints'
	text?: string
	// Asset ids to anchor to (optional; 0/1/many)
	asset_ids?: [...#IDRef]
	// Optional: verified traffic references that correspond to the specific vulnerability in this hint, in order; after the handover, report_finding can pass evidence_hint_id to carry these references.
	traffic_refs?: [...#TrafficRef]
}

#RecordIntelligenceInput: {
	kind!: "credential" | "lead" | "sensitive_data"
	// Short title; must not contain the raw text of passwords, tokens or sensitive data
	title!: string & !=""
	// The information actually obtained. For credentials, store the account/password/token etc. as a JSON string; for sensitive data give only a few samples, the count and the file location - pasting a whole database is forbidden
	content!: string & !=""
	// Real source: the command/request/response/file location and the key observation; fabrication is forbidden
	evidence!:   string & !=""
	confidence!: #Confidence
	// Credential: unverified/verified/invalid; lead: pending/in_progress/dismissed/converted; sensitive data: suspected/confirmed/dismissed. Defaults conservatively when omitted; verified requires evidence of a real successful authentication
	status?: string
	asset_ids?: [...int & >0]
}

#IntentIDInput: {
	// Intent id (= the work handle)
	intent_id!: #IDRef
}

#KillWorkInput:        #IntentIDInput
#GetWorkerOutputInput: #IntentIDInput

#SteerWorkInput: {
	// Id of the intent to correct (= the work handle)
	intent_id!: #IDRef
	// Course-correction instruction for the worker, stating clearly what to stop and what to turn to
	message!: string & !=""
}

#GetWorkerTraceInput: {
	// Intent id (= the work handle)
	intent_id!: #IDRef
	// Keyword: return only steps whose summary/full output matches it (optional; mutually exclusive with step_ids)
	q?: string
	// step_ids whose full content to fetch (from the results of ①/②; at most 5 per call - if more are passed only the first 5 are returned and the rest are listed in omitted_step_ids)
	step_ids?: [...(int | string)]
	// Maximum number of results for the summary stream/search (optional)
	limit?: int
}

#SearchAllWorkerTracesInput: {
	// Keyword (searched in the summary + full output of every work step)
	q!: string & !=""
	// Maximum number of results, default 100 (optional)
	limit?: int
}

// ---- Assets

#AddCompanyScopeInput: {
	// Company name (created if missing, reused if it exists; names are unique)
	company!: string & !=""
	// Asset scope, one entry per line: domain / URL / IP / CIDR / ICP filing / company keyword
	scope!: string
	// Basis for ownership (evidence/source); always fill this in
	reason?: string
	// Company logo URL (optional; only takes effect when a new company is created)
	logo?: string
}

#ScopeEntry: {
	kind!:  string
	value!: string
}

#AddTaskScopeInput: {
	// Batch: [{kind, value}]. kind is one of root_domain/subdomain/ip/cidr/icp/keyword.
	entries?: [...#ScopeEntry]
	// [Single] root_domain / subdomain / ip / cidr / icp / keyword
	kind?: string
	// [Single] domain / IP / CIDR / ICP / keyword
	value?: string
	// Basis for adding it (for auditing); always fill this in
	reason?: string
}

#ListAssetsInput: {
	// DSL query expression (see the tool description for syntax/fields). Must be non-empty when id/ids is not passed.
	dsl?: string
	// Asset type filter: root_domain|ip|subdomain|app|service|endpoint (a separate field that can be combined with dsl; type alone is not enough to query, dsl is still required)
	type?: string
	// Fetch directly by a single asset id (optional; mutually exclusive with dsl/type)
	id?: int
	// Fetch directly by several asset ids (optional; mutually exclusive with dsl/type)
	ids?: [...int]
	// Maximum number of results, default 10 (optional)
	limit?: int
	// Pagination offset, default 0 (optional)
	offset?: int & >=0
}

#ListUntestedAssetsInput: {
	// Asset type filter (optional): root_domain/subdomain/service/app/endpoint/ip
	type?: string
	// Page number, starting at 1 (default 1)
	page?: int
	// Items per page (default 10)
	page_size?: int
}

#ListCompaniesInput: {
	// Fuzzy filter on the company name (optional, case-insensitive); leave empty to return all
	search?: string
}

#IngestScanOutputInput: {
	// Path to the scanner output file inside the current working directory (relative or absolute within workspace)
	path!: string & !=""
	// Scanner output format (default auto)
	format?: "" | "auto" | "nmap" | "nuclei" | "httpx" | "ffuf"
}

#DeleteAssetsByHostInput: {
	// The host to delete: domain/subdomain/IP. Exact match, e.g. example.com or a.example.com or 1.2.3.4
	host!: string & !=""
}

#AssetAuth: {
	// What the secret is. password: an account password; token: a bearer/session/JWT token; api_key; cookie; ssh_key: a private key; hash: e.g. an NT hash; other.
	type?: "password" | "token" | "api_key" | "cookie" | "ssh_key" | "hash" | "other"
	// Account name, including any domain or realm (alice@corp.example). Leave out for a bare token or key.
	username?: string
	// The password (type password).
	password?: string
	// Any secret that is not a password: token, API key, cookie value, private key, hash.
	token?: string
	// Where you found it and what it gives access to, in one sentence.
	description?: string
	// valid = you logged in with it in this run; invalid = you tried and it was rejected; unverified = not tried (default).
	status?: "unverified" | "valid" | "invalid"
}

#AssetPort: {
	// Port number
	port!: int & >=0 & <=65535
	// Service name, e.g. http/ssh/mysql (optional)
	service?: string
}

#AssetItem: {
	// Asset type
	type!: "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint"
	// Root domain or subdomain (required for root_domain/subdomain)
	domain?: string
	// ICP filing number (optional)
	icp?: string
	// DNS record type: A/AAAA/CNAME/MX, etc. (optional for subdomain)
	record_type?: string
	// List of DNS record values (optional for subdomain, e.g. ["1.2.3.4","2.3.4.5"])
	record_value?: [...string]
	// IP address; must be an IPv4/IPv6 address, never a hostname (for a hostname use the domain field with type=subdomain); required for type ip; optional for types service/endpoint, where it links the IP
	ip?: string
	// List of domains bound to this IP (optional for type ip)
	bound_domains?: [...string]
	// List of open ports (optional for type ip)
	open_ports?: [...#AssetPort]
	// App name (required for type app)
	app_name?: string
	// Bundle ID (optional for type app)
	bundle_id?: string
	// App category (optional)
	category?: string
	// App description (optional)
	description?: string
	// App ICP filing (optional)
	app_icp?: string
	// Id of the owning company (optional for type app; an app cannot be attributed automatically through scope, so it must be specified explicitly. The id is returned by add_company_scope)
	company_id?: int & >0
	// Full URL including scheme and port (required for an HTTP service; service_type is set to http automatically)
	url?: string
	// List of fingerprints / tech stack, e.g. ["Nginx","Vue","Bootstrap"] (optional)
	technologies?: [...string]
	// HTTP response status code, e.g. 200/301/403/404 (optional)
	status_code?: int & >=0 & <=999
	// HTTP response body size in bytes (optional)
	content_length?: int
	// Content of the page <title> (optional)
	page_title?: string
	// favicon MMH3 hash (optional)
	favicon_mmh3?: string
	// Credentials you found that work on, or belong to, this service (optional, type service only). Record every credential here, in these fields, and nowhere else in a different shape. Appended to what is stored; a credential already stored is not duplicated.
	auth?: [...#AssetAuth]
	// Service name, e.g. ssh/mysql/redis (required for a non-HTTP service)
	service_name?: string
	// Port number (required for a non-HTTP service)
	port?: int & >=0 & <=65535
	// HTTP method: GET/POST/PUT/PATCH/DELETE, etc. (required for endpoint)
	method?: string
	// List of request parameters; each entry has location(query/body/header/path)/name/value/type (optional; appended, not overwritten)
	params?: [...{...}]
}

#InsertAssetsSchema: {
	// Array of assets; each element is one asset record
	assets!: [...#AssetItem]
}

// The tool checks each asset with #AssetItem, so one incorrect asset does not
// stop the batch.
#InsertAssetsInput: {
	assets!: [...{...}]
}

// ---- Tools that name a task

#TaskID: string & !=""

#TaskIDInput: {
	// Task id
	task_id!: #TaskID
}

#PauseTaskInput:            #TaskIDInput
#GetTaskGraphInput:         #TaskIDInput
#ListTaskFindingsInput:     #TaskIDInput
#ListTaskWorkerTracesInput: #TaskIDInput

#ResumeTaskInput: {
	// Id of the task to resume/reopen; may be omitted in an in-task main Agent conversation (defaults to the current task)
	task_id?: string
}

#SpawnTaskInput: {
	// Task description (a short title)
	description!: string
	// Task goal (what is to be achieved)
	goal!: string & !=""
	// Optional: parent task id (to link parent and child)
	parent_ref?: string
	// Optional: list of source task ids to inherit from read-only (at most 8). The subtask can reference, read-only, the assets/conclusions those tasks already established as its starting point; unlike parent_ref, which is a pure parent-child pointer, this is content inheritance.
	source_task_ids?: [...string]
	// Optional: id of the LLM profile for this subtask's planner/worker (see list_llm_profiles); if omitted it inherits from the parent task, then falls back to the globally active profile
	llm_profile_id?: int & >=0 | string
	// Optional: after this many seconds of accumulated actual run time, check exactly once and stop the task if it has fewer qualifying findings than required. 0 = off; a positive value must be at least 60 seconds; paused and queued time is not counted
	no_result_seconds?: int & >=0
	// Minimum number of distinct findings for the no-result stop, default 1; false positives are not counted
	no_result_min_findings?: int & >=0
	// Lowest finding severity that counts (that level and above); empty = any
	no_result_min_severity?: "" | #Severity
	// Optional: task-level timeout (seconds). When it expires a graceful wrap-up is triggered and the task enters the timeout terminal state; omitted or 0 = no time limit
	timeout_seconds?: int & >=0
	// Optional: planner heartbeat trigger interval (seconds). Once this long has passed since the last planning round ended / the task started with no trigger in between → a planning round is triggered (deadlock fallback + wake-up to supervise in-flight workers). Omitted or 0 = default 600 (10min);
	plan_heartbeat_seconds?: int & >=0
	// Optional: may be turned on for simple tasks; a seed intent (content = description + goal) is dispatched at creation so a worker starts testing right away without waiting for the first planner round; default false (the standard plan-then-execute flow).
	seed_first_intent?: bool
}

#AddTaskHintInput: {
	// Task id
	task_id!: #TaskID
	// [Prefer this] Array of hints; each element has the same fields as the top level (text/asset_ids/traffic_refs).
	hints?: [...#HintItem]
	// [single] Hint text
	text?: string
	// Asset ids to anchor to (optional, 0/1/many; asset ids within that task)
	asset_ids?: [...#IDRef]
	// Optional: verified traffic references that correspond to the specific vulnerability in this hint, in order; after the handover, report_finding can pass evidence_hint_id to carry these references.
	traffic_refs?: [...#TrafficRef]
}

#SetTaskGoalsInput: {
	// Task id
	task_id!: #TaskID
	// [Prefer this] Array of goals to add, processed in order. Each element: text (required; one independently verifiable final goal) + vulnclass (optional).
	goals?: [...#GoalItem]
	// [Single] One independently verifiable final goal
	text?: string
	// [Single] The corresponding vulnerability class (if clear), e.g. SQLi/IDOR; may be left empty for business-logic goals
	vulnclass?: string
}

#AddTaskIntentInput: {
	// Task id
	task_id!: #TaskID
	// [Prefer this] Array of exploration directions to add; each element has the same fields as the top level (summary/asset_ids/parent_ids/priority).
	intents?: [...#IntentItem]
	// [Single] One sentence describing this exploration direction: what to do + why
	summary?: string
	// Target asset ids (optional, 0/1/many)
	asset_ids?: [...#IDRef]
	// Upstream anchor fact/finding node ids (optional, 0/1/many; leave empty for a brand-new top-level direction)
	parent_ids?: [...#IDRef]
	// Priority 0-10, default 5; 8-10 is recommended for urgent directly submitted intents
	priority?: int & >=0 & <=10
}

#GetTaskWorkerTraceInput: {
	// Task id
	task_id!: #TaskID
	// Intent id (a work in that task)
	intent_id!: #IDRef
	// Optional: ids of the steps whose full content to fetch (at most 5 per call; if more are passed only the first 5 are returned and the rest are listed in omitted_step_ids)
	step_ids?: [...(int | string)]
}

#SearchTaskWorkerTracesInput: {
	// Task id
	task_id!: #TaskID
	// Search keyword
	q!: string & !=""
}

#GetTaskNodeDetailInput: {
	// Task id
	task_id!: #TaskID
	// Exploration graph node id (not an asset id)
	id!: #IDRef
}

// ---- Finding records

#UpdateFindingReportInput: {
	// Target finding id (the id returned by report_finding)
	finding_id!: #IDRef
	// Full text of the detailed report, in Markdown
	report!: string & !=""
	// The evidence version returned by get_finding_traffic; used to prevent the report from overwriting newer evidence changes
	evidence_version?: int & >=0
}

#GetFindingTrafficInput: {
	// Standalone finding record ID
	finding_id!: #IDRef
	// Binding ID from the list; omit to return the list
	binding_id?: #IDRef
	// request or response; defaults to response
	side?:   "" | "request" | "response"
	offset?: int & >=0
	length?: int & >=0
}

#BindFindingTrafficInput: {
	// Standalone finding record ID, read from the finding_id field of list_task_findings / get_task_node_detail
	finding_id!: #IDRef
	// Optional: verified traffic references that correspond to the specific vulnerability in this hint, in order; after the handover, report_finding can pass evidence_hint_id to carry these references.
	traffic_refs!: [#TrafficRef, ...#TrafficRef]
}

#SearchFindingDuplicatesInput: {
	// Standalone findings record ID, not the exploration node ID
	finding_id!: #IDRef
	// Page number, starting at 1, 20 per page
	page?: int & >=0
}

#GetFindingRecordInput: {
	// Standalone findings record ID, not the exploration node ID
	finding_id!: #IDRef
}

#MergeFindingRecordsInput: {
	// ID of the shared source task
	task_id!: #IDRef
	// List of standalone finding record IDs
	finding_ids!: [#IDRef, ...#IDRef]
	// Name of the shared actual defect
	title!: string & !=""
	// Concrete evidence and the reason for merging; the same class alone is not enough
	reason!: string & !=""
}

#GetFindingCaseInput: {
	// Finding case ID
	case_id!: #IDRef
	// Page number, starting at 1, 20 per page
	page?: int & >=0
}

#UpdateFindingCaseReportInput: {
	// Finding case ID
	case_id!: #IDRef
	// The version actually read from get_finding_case
	version!: int & >=0
	// Name of the shared actual defect
	title!: string & !=""
	// Complete unified Markdown report covering the evidence of all members
	report!: string & !=""
	// critical|high|medium|low
	severity!: #Severity
	// Severity rationale based on verified impact; do not simply take the highest severity
	severity_reason!: string & !=""
}

#CaseDecision: {
	// ID of the selected standalone finding record
	finding_id!: #IDRef
	verdict!:    "independent" | "merged"
	// Reason for the verdict, citing evidenced commonalities or different code paths; the same class, title or asset alone does not prove a common root cause
	reason!: string & !=""
	// Concrete material from the original reports/evidence that supports the same or a different root cause; when the same root cause cannot be confirmed, choose independent and explain why
	root_cause_evidence!: string & !=""
}

#CompleteFindingCaseReviewInput: {
	// Summary of the review result
	summary!: string & !=""
	decisions!: [...#CaseDecision]
}

// ---- Platform

#CreateSkillInput: {
	// Skill name (starts with a lower-case letter; letters/digits/hyphens)
	name!: string & !=""
	// Skill description (required; says what it does / when to use it)
	description!: string & !=""
	// Markdown body instructions (optional)
	instructions?: string
}

#UpdateSkillFileInput: {
	// Skill name
	name!: string & !=""
	// Full file content
	content!: string
	// Relative path (optional, default SKILL.md, e.g. scripts/run.py)
	file?: string
}

#CustomToolInput: {
	// Tool key (starts with a lower-case letter; letters/digits/underscores)
	key!: string & !=""
	// shell | command | script (Python only) | http. shell = bash environment declaration (only tells the model the tool can be called directly in bash; no exec/schema needed); the other three require exec
	kind!: #CustomToolKind
	// Description sent to the model
	description?: string
	// Execution spec (not needed for the shell kind): command→{command}; script→{code}; http→{method,url,headers,body,proxy,use_recording_proxy}
	exec?: {...}
	// Parameter JSON Schema (may be left empty for shell/command/script; required for http and must contain properties)
	schema?: {...}
	// Agent keys to bind to (optional)
	agents?: [...string]
	// Whether the tool is deferred (no effect for the shell kind; turn on only for rarely used command/script/http tools)
	deferred?: bool
	// Whether it is enabled (default true)
	enabled?: bool
}

#CreateCustomToolInput: #CustomToolInput
#UpdateCustomToolInput: #CustomToolInput

#CreateMcpInput: {
	// MCP server name
	name!: string & !=""
	// stdio | http / sse
	transport!: "stdio" | "http" | "sse"
	// Launch command for stdio (e.g. npx)
	command?: string
	// Array of command arguments
	args?: [...string]
	// Environment variables {KEY:VALUE}
	env?: {[string]: string}
	// URL for http/sse
	url?: string
	// Whether it is enabled (default true)
	enabled?: bool
	// http: skip TLS certificate verification (set true for self-signed certificates, default false)
	insecure?: bool
}

#UpdateMcpInput: {
	// ID of the MCP server to modify
	id!: int & >0
	// MCP server name
	name!: string & !=""
	// stdio | http / sse
	transport!: "stdio" | "http" | "sse"
	// Launch command for stdio (e.g. npx)
	command?: string
	// Array of command arguments
	args?: [...string]
	// Environment variables {KEY:VALUE}
	env?: {[string]: string}
	// URL for http/sse
	url?: string
	// Whether it is enabled (default true)
	enabled?: bool
	// http: skip TLS certificate verification (set true for self-signed certificates, default false)
	insecure?: bool
}

// ---- Traffic and callbacks

#TrafficSearchInput: {
	// Filter by host (required; e.g. '107.172.96.177', '107.172.96.177:8082' or 'http://107.172.96.177:8082/path')
	host!: string & !=""
	// URL substring filter (optional, e.g. 'api' / 'login')
	contains?: string
	// Full-text body search (optional, at least 3 characters), matching request/response headers and bodies, e.g. 'password' / 'root:x:0' / 'internal test'
	body_contains?: string
	// Entries per page, default 3, max 10
	limit?: int
	// Page number, starting at 0, default 0 (paginated by ts descending)
	page?: int
}

#TrafficGetInput: {
	// The complete traffic ID from the traffic page or returned by traffic_search (not a list row number)
	id!: string & !=""
}

#TrafficBlobInput: {
	// The 64-character hex value after @blob sha256: in traffic_get
	hash!: string & !=""
	// Starting byte offset, default 0
	offset?: int
	// Number of bytes to read in this call, default and maximum 8192
	length?: int
}

#DiffIdentityInput: {
	// traffic ID recorded under the baseline (original) identity
	baseline_id!: string & !=""
	// traffic ID recorded under the other identity
	comparison_id!: string & !=""
	// optional analyst note describing the two identities or the suspected object
	note?: string
}

#OastTokenInput: {
	// optional note describing where the token will be injected
	label?: string
	// token lifetime in minutes, default 60, maximum 1440
	ttl_minutes?: int
}

#OastPollInput: {
	// token returned by oast_token
	token!: string & !=""
	// return interactions with id greater than this; use next_after_id from the previous poll
	after_id?: int
	// maximum interactions to return, default 20, max 100
	limit?: int
}
