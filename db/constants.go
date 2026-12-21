package db

// Node kinds stored in exploration_nodes.kind.
const (
	KindBegin   = "begin"
	KindGoal    = "goal"
	KindIntent  = "intent"
	KindFact    = "fact"
	KindFinding = "finding"
	KindHint    = "hint"
	KindDigest  = "digest"
)

// Digest node states for kind='digest'.
const (
	StateDigestActive     = "active"
	StateDigestSuperseded = "superseded"
)

// StateOrigin marks the initial root fact seeded when a task starts.
const StateOrigin = "origin"

// StateIntentDeleted marks a soft-deleted intent that keeps its lineage.
const StateIntentDeleted = "deleted"

// Edge relations stored in exploration_edges.rel.
const (
	RelSpawns      = "spawns"
	RelDerivedFrom = "derived_from"
	RelYields      = "yields"
	RelProves      = "proves"
	RelCovers      = "covers"
)
