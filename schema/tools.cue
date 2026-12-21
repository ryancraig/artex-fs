// Closed CUE contracts for ARTEX-FS agent write tools.
package contracts

#Severity:    "critical" | "high" | "medium" | "low"
#Confidence:  "observed" | "inferred"
#IntentTier:  "recon" | "exploit" | "verify"
#TrafficRole: "baseline" | "proof" | "verification" | "supporting"
#RetestVerdict: "reproduced" | "fixed" | "inconclusive"
#ConstraintType: "allow" | "deny"

// #IDRef accepts a positive integer or a positive decimal string.
#IDRef: (int & >0) | (string & =~"^[1-9][0-9]*$")

#TrafficRef: {
	traffic_id: string & !=""
	role?:      #TrafficRole | *"supporting"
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
	tier?:       #IntentTier | *"exploit"
}

#AddIntentInput: {
	intents?:    [#IntentItem, ...#IntentItem]
	summary?:    string & !=""
	asset_ids?:  [...#IDRef]
	parent_ids?: [...#IDRef]
	priority?:   int & >=0 & <=10
	tier?:       #IntentTier
} & ({intents: _} | {summary: _})

#FactItem: {
	summary:       string & !=""
	detail?:       string
	evidence?:     string
	confidence?:   #Confidence
	intent_id?:    #IDRef
	asset_ids?:    [...#IDRef]
	intelligence?: [..._]
}

#RecordFactInput: {
	facts?:        [#FactItem, ...#FactItem]
	summary?:      string & !=""
	detail?:       string
	evidence?:     string
	confidence?:   #Confidence
	intent_id?:    #IDRef
	asset_ids?:    [...#IDRef]
	intelligence?: [..._]
} & ({facts: _} | {summary: _})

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
} & ({goals: _} | {text: _})

#ConstraintItem: {
	type: #ConstraintType
	text: string & !=""
}

#SetConstraintsInput: {
	constraints?: [#ConstraintItem, ...#ConstraintItem]
	type?:        #ConstraintType
	text?:        string & !=""
} & ({constraints: _} | {type: _, text: _})

#RecordRetestResultInput: {
	verdict:  #RetestVerdict
	summary:  string & !=""
	evidence: string & !=""
}

#NodeDetailInput: {
	id: #IDRef
}

#ListFactsInput: {
	limit?:  int & >=1 & <=100 | *20
	before?: int & >=0 | *0
	q?:      string
}
