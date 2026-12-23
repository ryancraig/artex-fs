// The vocabulary of the Lantern repository: technical terms of this
// project that the lexiscope rules STE-100-06 and STE-100-07 do not report.
// The doc-lint gate loads this file over the built-in ste-100 ruleset:
//
//	lexiscope scan --ruleset ste-100 --ruleset vocabulary.cue ...
//
// Add a term only when it names a concept of the project, a tool or a
// standard. Rewrite other prose (ADR-0007).
vocabulary: {
	// Project process and OKF wiki concepts.
	acceptance:   true // acceptance criteria of a phase or issue
	decision:     true // architecture decision record
	development:  true // the development workflow
	resolution:   true // the resolution section of an issue
	verification: true // the verification section of a runbook

	// Power of 10 and linter terms (ADR-0006).
	adaptation:  true // a Power of 10 rule as ADR-0006 adapts it for Go
	deviation:   true // a Power of 10 rule that Lantern adapts
	suppression: true // a semscope allow comment or SARIF suppression entry
	ratchet:     true // the clean-path gate that stops regressions
	violation:   true // a policy or linter rule breach

	// Security, identity and API concepts.
	authentication: true // caller identity verification (Bearer JWT or ACP)
	authorization:  true // permission check (keto-cue or scope policy)
	delegation:     true // human delegator to AI agent authority chain
	hardening:      true // security controls on the API, container and runtime
	isolation:      true // failure-domain separation between Lantern and targets
	specification:  true // formal standard such as OASIS SARIF 2.1.0
	fingerprint:    true // deterministic SHA-256 finding identifier
	remediation:    true // fix guidance for a confirmed vulnerability
	redaction:      true // removal of credentials before export or logging
	attribution:    true // mapping an action to its delegator and agent
	validation:     true // schema check against a closed CUE definition
	disjunction:    true // CUE a | b value
	precondition:   true // Power of 10 rule 5 check before execution
	postcondition:  true // Power of 10 rule 5 check after execution
	transaction:    true // PostgreSQL or SQLite atomic unit
	ingestion:      true // deterministic scan-output parsing
	injection:      true // a weakness class such as SQL injection (CWE-89)
	inference:      true // "error reverse-inference", a technique of the api-recon skill
	reconstruction: true // "permission-tree reconstruction", a technique of the api-recon skill
	windowing:      true // "anchor windowing", a technique of the api-recon skill

	// Model API request fields.
	thinking:     true // the thinking field of an Anthropic request
	recording:    true // the recording proxy, a part of Lantern
	enrichment:   true // the enrichment client, a part of Lantern
	reasoning:    true // the reasoning effort setting of a model profile
	compaction:   true // folding cold exploration nodes into digests
	truncation:   true // capping tool output bytes with a disk spill pointer
	enumeration:  true // target surface discovery
	exploitation: true // active vulnerability proof
	invocation:   true // SARIF 2.1.0 run.invocations entry
	location:     true // SARIF 2.1.0 result.locations entry
	retest:       true // independent verification of a reported finding
	finding:      true // a security vulnerability or linter diagnostic
	findings:     true // plural of finding
	pentesting:   true // authorized security testing
	pending:      true // staged restore or approval state
	signing:      true // cryptographic signature operation
	logging:      true // structured audit log emission
	routing:      true // model tier or HTTP path selection
	streaming:    true // SSE or LLM response stream
	serving:      true // HTTP or MCP listener operation
	testing:      true // automated or manual verification
	staging:      true // temporary pre-commit file preparation
	binding:      true // linking captured traffic to a finding
	scoping:      true // restricting targets to authorized hosts and CIDRs
	gating:       true // blocking a pipeline on policy findings
	blocking:     true // a finding that fails the policy gate
	tracking:     true // recording work state across phases
	tooling:      true // dedicated security operations ACP deployment
	running:      true // active task or container state
	audience:     true // OAuth2 and JWT aud claim
	issuer:       true // JWT iss claim
	headless:     true // API-only server without a browser console
	surrogate:    true // ACP short-lived exchange token
	sidequestion: true // Go package name for independent side questions
	usage:        true // LLM token usage counts
	intelligence: true // task intelligence records (credentials, leads, sensitive data)
	exploration:  true // exploration graph of intents, facts, and findings
	conversation: true // persisted agent chat thread
}
