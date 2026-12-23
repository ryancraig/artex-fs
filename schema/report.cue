// Closed CUE contracts for OASIS SARIF 2.1.0, PentestReport, PolicyGate, Scope, and Budget.
package contracts

import "strings"

#APIVersion: "lantern.infrashift.io/v1"
#ReportKind: "PentestReport"

#POELevel: 0 | 1 | 2 | 3

#ReportFinding: {
	id:            int & >0
	fingerprint:   string & !=""
	vulnclass:     string & !=""
	name:          string & !=""
	severity:      #Severity
	status:        string & !=""
	poe_level:     #POELevel
	summary:       string & !=""
	evidence?:     string
	traffic_count: int & >=0
	retest?:       #RetestRecord
	assets?: [...string & !=""]
	location?: #FindingLocation
}

#SuppressedFinding: {
	rule:    string & !=""
	reason:  string & !=""
	finding: #ReportFinding
}

// With ACP, the Delegator is the person who started the task (the sub claim)
// and the actor is the Agent that acted for that person (the act.sub claim).
#ActorAttribution: {
	delegator?: string & !="" & strings.MaxRunes(256)
	actor?:     string & !="" & strings.MaxRunes(128)
}

#HTTPIdentity: {
	mode:        "lantern" | "browser-pool" | "custom"
	user_agent?: string & !=""
}

#PentestReport: {
	apiVersion:     #APIVersion
	kind:           #ReportKind
	task_id:        string & !=""
	name?:          string
	goal:           string & !=""
	status:         string & !=""
	generated_at:   string & !=""
	attribution?:   #ActorAttribution
	http_identity?: #HTTPIdentity
	findings: [...#ReportFinding]
	suppressed?: [...#SuppressedFinding]
	// Findings below the noise floor
	filtered?: [...#ReportFinding & {severity: "medium" | "low"}]
	gate: {
		passed:         bool
		blocking_count: int & >=0
		fail_on: [...#Severity]
		min_poe_level:         #POELevel
		require_verified_fix?: bool
	}
	usage?: {
		input_tokens:       int & >=0
		output_tokens:      int & >=0
		cache_read_tokens:  int & >=0
		cache_write_tokens: int & >=0
	}
}

#PolicyGate: {
	fail_on: [...#Severity] | *["critical", "high"]
	min_poe_level: #POELevel | *1
	// A fixed or resolved finding counts as open, unless its last retest
	// has the verdict fixed and recorded traffic as proof
	require_verified_fix: bool | *false
}

// The last completed retest of a finding
#RetestRecord: {
	verdict: #RetestVerdict
	// End of the retest, RFC 3339
	tested_at: string & !=""
	// Version or build of the target that the retest tested
	tested_version?: string & !=""
	summary:         string & !=""
	// Traffic that the retest recorded
	proof_traffic_ids: [...string & !=""]
	// True when the retest recorded traffic as proof
	verified: bool
}

// A finding that agrees with a rule is in the report, but it does not fail the
// gate. A critical or high finding cannot be noise: use a suppression for it,
// because a suppression has a reason.
#NoiseRule: {
	severity: "medium" | "low"
	// The rule applies up to this proof level. Level 0 has no evidence
	max_poe_level: #POELevel | *0
	// The rule applies to these weaknesses. If absent, it applies to all
	weaknesses?: [#Weakness, ...#Weakness]
}

#NoiseFloor: {
	rules: [...#NoiseRule] | *[{severity: "low", max_poe_level: 0}]
}

#Suppression: {
	id:           string & =~"^[A-Za-z0-9][A-Za-z0-9._-]*$"
	reason:       string & !=""
	fingerprint?: string & !=""
	vulnclass?:   string & !=""
	title?:       string & !=""
	expires?:     string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
}

#Suppressions: {
	suppressions: [...#Suppression]
	_specific: [for r in suppressions {
		[if r.fingerprint != _|_ {1}, if r.vulnclass != _|_ {1}, if r.title != _|_ {1}] & [_, ...]
	}]
}

// A host name, an IPv4 address, or "*." and a domain for its subdomains.
#ScopeHost: string & =~"^(\\*\\.)?[A-Za-z0-9_]([A-Za-z0-9._-]*[A-Za-z0-9_])?$"

#ScopePolicy: {
	// Host names. Use *.example.com for the subdomains of example.com
	allowed_hosts: [...#ScopeHost] | *[]
	// IP ranges in CIDR notation
	allowed_cidrs: [...string & !=""] | *[]
	// Ports. An empty list allows each port
	allowed_ports: [...int & >=1 & <=65535] | *[]
	// Host names that the task must not use
	denied_hosts: [...#ScopeHost] | *["metadata.google.internal"]
	// IP ranges that the task must not use
	denied_cidrs: [...string & !=""] | *["169.254.169.254/32"]
}

// #ModelRouting names the LLM profile for kinds of work. Each entry is the name
// of an LLM profile. A missing entry keeps the usual choice of profile.
#ModelRouting: {
	tiers?: {
		recon?:   #ProfileName
		exploit?: #ProfileName
		verify?:  #ProfileName
	}
	compaction?: #ProfileName
	titles?:     #ProfileName
	// The conversations of an agent, by its key: for example reporter, which
	// writes the report of each finding. The binding of the agent and the
	// profile of the conversation come first.
	agents?: {[#AgentKey]: #ProfileName}
}

#AgentKey: string & =~"^[A-Za-z0-9_.-]{1,64}$"

#ProfileName: string & =~"^[^\\x00-\\x1f]{1,200}$"

#RunBudget: {
	// The turn limit of a worker. 0 keeps the limit of the worker agent, which
	// is no limit when the agent sets none.
	max_turns_per_intent:  int & >=0 & <=200 | *0
	max_tokens_per_intent: int & >=0 | *0
	max_task_tokens:       int & >=0 | *0
	max_cost_usd:          number & >=0 | *0
	tool_output_chars:     int & >=1024 & <=65536 | *30000
	// The task wraps up after this number of intents end in a row with no new
	// finding. 0 turns the rule off.
	stop_after_idle_intents: int & >=0 & <=1000 | *10
}
