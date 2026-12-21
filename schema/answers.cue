// Closed CUE contracts for the JSON answers of a model.
package contracts

import (
	"list"
	"strings"
)

#JudgeAction: "allow" | "ask" | "deny"

// The comment has three parts, and each part has text.
#JudgeVerdict: {
	decision: #JudgeAction
	comment:  strings.MaxRunes(2400) & =~"^\\s*Actual operation: .*\\S.*; Consequence if successful: .*\\S.*; Matched rule: .*\\S"
}

#CredentialAnswer: {
	accounts!: [...#CredentialAccount] & list.MaxItems(100)
}

#CredentialAccount: {
	label?:    null | string
	username?: null | string
	password?: null | string
	token?:    null | string
	cookie?:   null | string
	endpoint?: null | string
	protocol?: null | string
}
