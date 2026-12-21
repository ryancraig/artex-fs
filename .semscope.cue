// The semscope overlay of ARTEX-FS (zmake semscope). ADR-0006 in
// .okfw/decisions adapts the NASA Power of 10 rules to Go.
package overlay

// R3 deviation (ADR-0006): Go allocates memory at run time, and pgx,
// sqlite and CUE allocate too. Hard caps stand in for the rule: each
// slice, buffer, batch, queue and request body has a fixed upper bound.
rules: "NASA-P10-03": enabled: false

// R7 with type information: each call, defer and go statement that drops an
// error is a finding.
rules: "NASA-P10-07": params: go_types: true
