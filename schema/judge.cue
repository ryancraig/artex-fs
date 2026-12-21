// Closed CUE contract for the LLM safety judge verdict.
package contracts

#JudgeAction: "allow" | "ask" | "deny"

#JudgeVerdict: {
	decision: #JudgeAction
	comment:  string & !="" & =~"^Actual operation: .+?; Consequence if successful: .+?; Matched rule: .+$"
}
