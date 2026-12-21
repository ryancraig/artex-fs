// Package toolguard enforces memory, timeout, PID, and output bounds
// for agent Bash commands and custom command tools.
package toolguard

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/infrashift/lantern/internal/assert"
)

// EnvToolMemoryLimitMB and related constants configure per-command tool guards.
const (
	EnvToolMemoryLimitMB = "LANTERN_TOOL_MEMORY_LIMIT_MB"
	EnvToolTimeoutS      = "LANTERN_TOOL_TIMEOUT_S"
	EnvToolPidsLimit     = "LANTERN_TOOL_PIDS_LIMIT"
	EnvToolCgroupParent  = "LANTERN_TOOL_CGROUP_PARENT"

	DefaultToolMemoryLimitMB = 2048
	DefaultToolTimeoutS      = 120
	DefaultMaxToolTimeoutS   = 600
	DefaultToolPidsLimit     = 256
	DefaultPollInterval      = 200 * time.Millisecond
	DefaultGrace             = 1 * time.Second
	DefaultMaxOutputBytes    = 50 << 20 // 50 MiB, equal to norma's background task cap
)

// Config controls per-command resource guards.
type Config struct {
	MemoryLimitMB  int           // 0 disables per-command memory guard
	Timeout        time.Duration // default command timeout
	MaxTimeout     time.Duration // upper bound for per-call timeout_ms
	PidsLimit      int           // 0 disables per-command cgroup pids.max
	PollInterval   time.Duration // RSS watchdog poll interval
	Grace          time.Duration // over-limit duration before kill (spikes >=1.25x kill immediately)
	MaxOutputBytes int           // hard cap on captured combined stdout+stderr
}

// FromEnv reads the active guard configuration from environment variables.
// Unset or invalid values use safe defaults.
func FromEnv() Config {
	memMB := parseNonNegLimit(os.Getenv(EnvToolMemoryLimitMB), DefaultToolMemoryLimitMB)
	timeoutS := parsePositiveInt(os.Getenv(EnvToolTimeoutS), DefaultToolTimeoutS)
	if int64(memMB) > math.MaxInt64/(1<<20) {
		memMB = DefaultToolMemoryLimitMB
	}
	if int64(timeoutS) > math.MaxInt64/int64(time.Second) {
		timeoutS = DefaultToolTimeoutS
	}
	pids := parseNonNegLimit(os.Getenv(EnvToolPidsLimit), DefaultToolPidsLimit)

	maxTimeoutS := DefaultMaxToolTimeoutS
	if timeoutS > maxTimeoutS {
		maxTimeoutS = timeoutS
	}
	cfg := Config{
		MemoryLimitMB:  memMB,
		Timeout:        time.Duration(timeoutS) * time.Second,
		MaxTimeout:     time.Duration(maxTimeoutS) * time.Second,
		PidsLimit:      pids,
		PollInterval:   DefaultPollInterval,
		Grace:          DefaultGrace,
		MaxOutputBytes: DefaultMaxOutputBytes,
	}
	assert.That(cfg.Timeout > 0, "default timeout must be positive")
	assert.That(cfg.MaxTimeout >= cfg.Timeout, "max timeout must be at least default timeout")
	assert.That(cfg.MaxOutputBytes > 0, "max output bytes must be positive")
	return cfg
}

func (c Config) withDefaults() Config {
	if c.Timeout <= 0 {
		c.Timeout = DefaultToolTimeoutS * time.Second
	}
	if c.MaxTimeout < c.Timeout {
		c.MaxTimeout = c.Timeout
	}
	if c.MaxTimeout < DefaultMaxToolTimeoutS*time.Second {
		c.MaxTimeout = DefaultMaxToolTimeoutS * time.Second
	}
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultPollInterval
	}
	if c.Grace < 0 {
		c.Grace = 0
	}
	if c.MaxOutputBytes <= 0 {
		c.MaxOutputBytes = DefaultMaxOutputBytes
	}
	assert.That(c.Timeout > 0, "resolved timeout must be positive")
	assert.That(c.MaxTimeout >= c.Timeout, "resolved max timeout must cover timeout")
	assert.That(c.PollInterval > 0, "resolved poll interval must be positive")
	assert.That(c.MaxOutputBytes > 0, "resolved max output bytes must be positive")
	return c
}

// MemoryLimitBytes returns the configured per-command memory cap in bytes,
// or 0 when disabled.
func (c Config) MemoryLimitBytes() int64 {
	if c.MemoryLimitMB <= 0 || int64(c.MemoryLimitMB) > math.MaxInt64/(1<<20) {
		return 0
	}
	assert.That(c.MemoryLimitMB > 0, "memory limit MB must be positive")
	limit := int64(c.MemoryLimitMB) * 1024 * 1024
	assert.That(limit > 0, "positive memory limit must yield positive bytes")
	return limit
}

// ResolveTimeout computes the effective timeout for a Bash command from an
// optional model-supplied timeout_ms value.
func (c Config) ResolveTimeout(requestedMS int) time.Duration {
	c = c.withDefaults()
	assert.That(c.Timeout > 0, "config default timeout must be positive")
	assert.That(c.MaxTimeout >= c.Timeout, "config max timeout must cover default timeout")
	if requestedMS <= 0 {
		return c.Timeout
	}
	if int64(requestedMS) > int64(c.MaxTimeout/time.Millisecond) {
		return c.MaxTimeout
	}
	resolved := time.Duration(requestedMS) * time.Millisecond
	assert.That(resolved > 0 && resolved <= c.MaxTimeout, "resolved timeout must stay within bounds")
	return resolved
}

// RSSWatchdogAvailable reports whether the guard can sample process memory on this host.
func (c Config) RSSWatchdogAvailable() bool {
	limit := c.MemoryLimitBytes()
	assert.That(limit >= 0, "memory limit bytes must be non-negative")
	assert.That(c.MemoryLimitMB <= 0 || limit >= 0, "memory limit computation must be safe")
	return limit > 0 && watchdogAvailable()
}

// Summary formats the active resource limits for startup logs.
func (c Config) Summary() string {
	c = c.withDefaults()
	mem := "disabled"
	if c.MemoryLimitMB > 0 {
		mem = fmt.Sprintf("%dMiB", c.MemoryLimitMB)
	}
	pids := "disabled"
	if c.PidsLimit > 0 {
		pids = strconv.Itoa(c.PidsLimit)
	}
	out := fmt.Sprintf("memory=%s timeout=%ds pids=%s (cgroup_v2=%t, rss_watchdog=%t)",
		mem, int(c.Timeout/time.Second), pids, CgroupV2Available(), c.RSSWatchdogAvailable())
	assert.That(out != "", "summary string must not be empty")
	assert.That(c.Timeout > 0, "summary timeout must be positive")
	return out
}

func parseNonNegLimit(raw string, def int) int {
	assert.That(def >= 0, "default non-negative limit must be non-negative")
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return def
	}
	switch v {
	case "0", "off", "false", "disabled", "none":
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return def
	}
	assert.That(n >= 0, "parsed non-negative limit must be non-negative")
	return n
}

func parsePositiveInt(raw string, def int) int {
	assert.That(def > 0, "default positive int must be positive")
	v := strings.TrimSpace(raw)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	assert.That(n > 0, "parsed positive int must be positive")
	return n
}
