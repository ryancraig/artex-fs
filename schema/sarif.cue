// Closed CUE contract for OASIS SARIF 2.1.0 output logs.
package contracts

#SARIFLevel: "none" | "note" | "warning" | "error"
#SARIFKind:  "notApplicable" | "pass" | "fail" | "review" | "open" | "informational"

#SARIFMessage: {
	text:      string & !=""
	markdown?: string
}

#SARIFMultiformatMessage: {
	text:      string & !=""
	markdown?: string
}

#SARIFReportingDescriptor: {
	id:                string & !=""
	name?:             string & !=""
	shortDescription?: #SARIFMultiformatMessage
	fullDescription?:  #SARIFMultiformatMessage
	helpUri?:          string & !=""
	defaultConfiguration?: {
		level?: #SARIFLevel
	}
	properties?: {
		tags?:                [...string & !=""]
		"security-severity"?: string & =~"^[0-9]+(\\.[0-9]+)?$"
		...
	}
}

#SARIFArtifactLocation: {
	uri:        string & !=""
	uriBaseId?: string & !=""
}

#SARIFLogicalLocation: {
	name?:               string & !=""
	fullyQualifiedName?: string & !=""
	kind?:               string & !=""
}

#SARIFLocation: {
	physicalLocation?: {
		artifactLocation: #SARIFArtifactLocation
	}
	logicalLocations?: [...#SARIFLogicalLocation]
	message?:          #SARIFMessage
}

#SARIFSuppression: {
	kind:           "inSource" | "external"
	status?:        "accepted" | "underReview" | "rejected"
	justification?: string
	properties?:    {...}
}

#SARIFWebRequest: {
	index?:    int & >=0
	protocol?: string
	version?:  string
	target?:   string
	method?:   string
	headers?:  {[string]: string}
	body?: {
		text?: string
	}
}

#SARIFWebResponse: {
	index?:        int & >=0
	protocol?:     string
	version?:      string
	statusCode?:   int & >=100 & <=599
	reasonPhrase?: string
	headers?:      {[string]: string}
	body?: {
		text?: string
	}
}

#SARIFResult: {
	ruleId:               string & !=""
	ruleIndex:            int & >=0
	kind?:                #SARIFKind
	level:                #SARIFLevel
	rank?:                number & >=-1 & <=100
	message:              #SARIFMessage
	locations?:           [...#SARIFLocation]
	partialFingerprints?: {[string]: string & !=""}
	webRequest?:          #SARIFWebRequest
	webResponse?:         #SARIFWebResponse
	suppressions?:        [...#SARIFSuppression]
	properties?:          {...}
}

#SARIFInvocation: {
	executionSuccessful: bool
	startTimeUtc?:       string & !=""
	endTimeUtc?:         string & !=""
	properties?:         {...}
}

#SARIFRun: {
	tool: {
		driver: {
			name:             string & !=""
			semanticVersion?: string & !=""
			informationUri?:  string & !=""
			rules:            [...#SARIFReportingDescriptor]
		}
	}
	automationDetails?: {
		id?: string & !=""
	}
	invocations?: [...#SARIFInvocation]
	results:      [...#SARIFResult]
}

#SARIFLog: {
	$schema: "https://json.schemastore.org/sarif-2.1.0.json"
	version: "2.1.0"
	runs:    [#SARIFRun, ...#SARIFRun]
}
