// Package assert holds the run-time assertions of NASA Power of 10 rule 5.
//
// An assertion checks a programmer error: a broken precondition, invariant,
// or postcondition. Code that gets bad input returns an error instead.
// An assertion has no side effects.
package assert

// That panics with msg when cond is false.
func That(cond bool, msg string) {
	if !cond {
		panic("lantern: assertion failed: " + msg)
	}
}
