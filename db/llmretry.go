package db

import (
	"encoding/json"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

const settingLLMRetryPolicy = "llm_retry_policy"

// RetryRule holds try count and interval limits for one retry layer.
type RetryRule struct {
	Attempts   int `json:"attempts"`
	IntervalMS int `json:"interval_ms"`
}

// Interval returns the fixed retry interval, or 0 if unset.
func (r RetryRule) Interval() time.Duration {
	if r.IntervalMS <= 0 {
		return 0
	}
	return time.Duration(r.IntervalMS) * time.Millisecond
}

// Or fills zero fields of r from fallback.
func (r RetryRule) Or(fallback RetryRule) RetryRule {
	if r.Attempts == 0 {
		r.Attempts = fallback.Attempts
	}
	if r.IntervalMS == 0 {
		r.IntervalMS = fallback.IntervalMS
	}
	return r
}

const (
	maxRetryAttempts   = 20
	maxRetryIntervalMS = 3600_000
)

// Clamped bounds r to safe try and interval limits.
func (r RetryRule) Clamped() RetryRule {
	if r.Attempts < -1 {
		r.Attempts = -1
	}
	if r.Attempts > maxRetryAttempts {
		r.Attempts = maxRetryAttempts
	}
	if r.IntervalMS < 0 {
		r.IntervalMS = 0
	}
	if r.IntervalMS > maxRetryIntervalMS {
		r.IntervalMS = maxRetryIntervalMS
	}
	assert.That(r.Attempts >= -1 && r.Attempts <= maxRetryAttempts, "clamped attempts must be in [-1, max]")
	assert.That(r.IntervalMS >= 0 && r.IntervalMS <= maxRetryIntervalMS, "clamped interval must be in [0, max]")
	return r
}

// Clamped bounds all fields of o to safe retry limits.
func (o RetryOverride) Clamped() RetryOverride {
	o.Connect, o.Empty, o.Stream = o.Connect.Clamped(), o.Empty.Clamped(), o.Stream.Clamped()
	return o
}

// LLMRetryPolicy holds global retry settings for all five retry layers.
type LLMRetryPolicy struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
	Breaker RetryRule `json:"breaker"`
	Intent  RetryRule `json:"intent"`
}

// Clamped bounds all five rules of p to safe retry limits.
func (p LLMRetryPolicy) Clamped() LLMRetryPolicy {
	p.Connect, p.Empty, p.Stream = p.Connect.Clamped(), p.Empty.Clamped(), p.Stream.Clamped()
	p.Breaker, p.Intent = p.Breaker.Clamped(), p.Intent.Clamped()
	return p
}

// LLMRetryPolicy reads the global retry policy, or returns the zero value when unset.
func (d *DB) LLMRetryPolicy() LLMRetryPolicy {
	var p LLMRetryPolicy
	if d == nil {
		return p
	}
	raw, ok, err := d.GetSetting(settingLLMRetryPolicy)
	if err != nil || !ok || raw == "" {
		return p
	}
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		return LLMRetryPolicy{}
	}
	return p.Clamped()
}

// SetLLMRetryPolicy clamps and stores the global retry policy.
func (d *DB) SetLLMRetryPolicy(p LLMRetryPolicy) error {
	assert.That(d != nil, "DB must not be nil")
	raw, err := json.Marshal(p.Clamped())
	if err != nil {
		return err
	}
	assert.That(len(raw) > 0, "marshaled JSON must not be empty")
	return d.SetSetting(settingLLMRetryPolicy, string(raw))
}
